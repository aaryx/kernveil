// Package vuln provides a bounded vulnerability-intelligence provider abstraction
// with an OSV client and deterministic fixture provider.
//
// Absence of matching advisories is not evidence that a package is safe. An
// unavailable or incomplete provider is a fail-closed condition for strict policy.
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/netguard"
)

// Status is the classification of one vulnerability query.
type Status string

const (
	StatusNone        Status = "NO_MATCHING_ADVISORIES"
	StatusFound       Status = "ADVISORIES_FOUND"
	StatusUnavailable Status = "PROVIDER_UNAVAILABLE"
	StatusIncomplete  Status = "INCOMPLETE_INFORMATION"
)

// Severity levels are only reported when the provider states them.
const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityModerate = "MODERATE"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityUnknown  = "UNKNOWN"
)

// Advisory is one normalized advisory record.
type Advisory struct {
	ID             string   `json:"id"`
	Summary        string   `json:"summary,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	SeveritySource string   `json:"severity_source,omitempty"`
	Withdrawn      bool     `json:"withdrawn,omitempty"`
	Aliases        []string `json:"aliases,omitempty"`
	References     []string `json:"references,omitempty"`
	Modified       string   `json:"modified,omitempty"`
}

// Result is deterministic evidence for one package version query.
type Result struct {
	Status      Status     `json:"status"`
	Provider    string     `json:"provider"`
	Ecosystem   string     `json:"ecosystem"`
	Name        string     `json:"name"`
	Version     string     `json:"version"`
	Advisories  []Advisory `json:"advisories,omitempty"`
	RetrievedAt string     `json:"retrieved_at,omitempty"`
	Explanation string     `json:"explanation,omitempty"`
}

// Provider queries advisories for one exact package version.
type Provider interface {
	ID() string
	Query(ctx context.Context, ecosystem, name, version string) (Result, error)
}

// Rank maps a stated severity to an ordered level. Unknown/unstated severities rank 0.
func Rank(severity string) int {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityModerate, SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// MaxSeverity returns the highest stated severity in the result.
func (r Result) MaxSeverity() string {
	best := 0
	out := ""
	for _, a := range r.Advisories {
		if a.Withdrawn {
			continue
		}
		if rank := Rank(a.Severity); rank > best {
			best = rank
			out = strings.ToUpper(strings.TrimSpace(a.Severity))
		}
	}
	return out
}

// ActiveCount counts non-withdrawn advisories.
func (r Result) ActiveCount() int {
	n := 0
	for _, a := range r.Advisories {
		if !a.Withdrawn {
			n++
		}
	}
	return n
}

// FixtureProvider is a deterministic in-memory provider for regression tests.
type FixtureProvider struct {
	IDValue string
	Results map[string]Result
	Err     error
}

// NewFixtureProvider builds a fixture keyed by ecosystem/name@version.
func NewFixtureProvider(id string, results map[string]Result) *FixtureProvider {
	if id == "" {
		id = "fixture"
	}
	return &FixtureProvider{IDValue: id, Results: results}
}

// ID returns the provider identifier.
func (f *FixtureProvider) ID() string {
	if f.IDValue == "" {
		return "fixture"
	}
	return f.IDValue
}

// Query returns the fixture result, or a provider-unavailable classification.
func (f *FixtureProvider) Query(_ context.Context, ecosystem, name, version string) (Result, error) {
	if f.Err != nil {
		return Result{
			Status:      StatusUnavailable,
			Provider:    f.ID(),
			Ecosystem:   ecosystem,
			Name:        name,
			Version:     version,
			Explanation: f.Err.Error(),
		}, f.Err
	}
	key := strings.ToLower(ecosystem) + "/" + name + "@" + version
	if r, ok := f.Results[key]; ok {
		r.Provider = f.ID()
		r.Ecosystem = ecosystem
		r.Name = name
		r.Version = version
		return r, nil
	}
	return Result{
		Status:      StatusNone,
		Provider:    f.ID(),
		Ecosystem:   ecosystem,
		Name:        name,
		Version:     version,
		Explanation: "no fixture advisory for this exact version",
	}, nil
}

// OSVOptions configures the OSV API client.
type OSVOptions struct {
	BaseURL           string
	Timeout           time.Duration
	MaxResponseBytes  int64
	HTTPClient        *http.Client
	AllowInsecureHTTP bool
	Now               func() time.Time
}

// OSVProvider queries the OSV query API for an exact version.
type OSVProvider struct {
	baseURL   *url.URL
	client    *http.Client
	maxBytes  int64
	allowHTTP bool
	now       func() time.Time
}

// NewOSVProvider constructs a bounded OSV client. HTTPS is mandatory unless the
// caller explicitly opts into an insecure local fixture.
func NewOSVProvider(opts OSVOptions) (*OSVProvider, error) {
	raw := strings.TrimSpace(opts.BaseURL)
	if raw == "" {
		raw = "https://api.osv.dev"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid OSV base URL %q", raw)
	}
	if u.Scheme != "https" && !(opts.AllowInsecureHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("OSV base URL must use https (got %q)", u.Scheme)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:   timeout,
			Transport: netguard.NewHTTPTransport(netguard.AllowLoopbackForURL(u, opts.AllowInsecureHTTP), timeout),
		}
	}
	wrapped := *client
	origCheck := client.CheckRedirect
	allowedHost := strings.ToLower(u.Host)
	allowedScheme := u.Scheme
	wrapped.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("OSV redirect limit exceeded")
		}
		if req.URL.Scheme != allowedScheme || strings.ToLower(req.URL.Host) != allowedHost {
			return fmt.Errorf("OSV cross-origin redirect to %s://%s blocked", req.URL.Scheme, req.URL.Host)
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &OSVProvider{baseURL: u, client: &wrapped, maxBytes: maxBytes, allowHTTP: opts.AllowInsecureHTTP, now: now}, nil
}

// ID returns the stable provider identifier.
func (p *OSVProvider) ID() string { return "osv" }

type osvVulnerability struct {
	ID         string   `json:"id"`
	Summary    string   `json:"summary"`
	Aliases    []string `json:"aliases"`
	Modified   string   `json:"modified"`
	Withdrawn  string   `json:"withdrawn"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

func osvEcosystem(ecosystem string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "pypi":
		return "PyPI", nil
	case "npm":
		return "npm", nil
	default:
		return "", fmt.Errorf("OSV provider does not support ecosystem %q", ecosystem)
	}
}

// Query performs one bounded OSV exact-version query.
func (p *OSVProvider) Query(ctx context.Context, ecosystem, name, version string) (Result, error) {
	res := Result{Provider: p.ID(), Ecosystem: ecosystem, Name: name, Version: version}
	osvEco, err := osvEcosystem(ecosystem)
	if err != nil {
		res.Status = StatusIncomplete
		res.Explanation = err.Error()
		return res, err
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
		res.Status = StatusIncomplete
		res.Explanation = "OSV query requires exact package name and version"
		return res, errors.New(res.Explanation)
	}
	body, err := json.Marshal(map[string]any{
		"version": version,
		"package": map[string]string{"name": name, "ecosystem": osvEco},
	})
	if err != nil {
		res.Status = StatusIncomplete
		return res, err
	}
	target := *p.baseURL
	target.Path = strings.TrimRight(p.baseURL.Path, "/") + "/v1/query"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		res.Status = StatusUnavailable
		res.Explanation = err.Error()
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "KERNVEIL-SupplyChain-OSV/0.1")

	resp, err := p.client.Do(req)
	if err != nil {
		res.Status = StatusUnavailable
		res.Explanation = err.Error()
		return res, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		res.Status = StatusUnavailable
		res.Explanation = fmt.Sprintf("OSV returned HTTP %d", resp.StatusCode)
		return res, errors.New(res.Explanation)
	}
	limited := io.LimitReader(resp.Body, p.maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		res.Status = StatusUnavailable
		res.Explanation = err.Error()
		return res, err
	}
	if int64(len(data)) > p.maxBytes {
		res.Status = StatusIncomplete
		res.Explanation = "OSV response exceeded configured size bound"
		return res, errors.New(res.Explanation)
	}
	var payload struct {
		Vulns []osvVulnerability `json:"vulns"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&payload); err != nil {
		res.Status = StatusIncomplete
		res.Explanation = "malformed OSV response: " + err.Error()
		return res, err
	}
	res.RetrievedAt = p.now().UTC().Format(time.RFC3339Nano)
	res.Advisories = normalizeOSV(payload.Vulns)
	if len(res.Advisories) == 0 {
		res.Status = StatusNone
		res.Explanation = "no matching advisories returned for this exact version"
	} else {
		res.Status = StatusFound
		res.Explanation = fmt.Sprintf("%d advisory record(s) returned", len(res.Advisories))
	}
	return res, nil
}

func normalizeOSV(vulns []osvVulnerability) []Advisory {
	out := make([]Advisory, 0, len(vulns))
	for _, v := range vulns {
		if strings.TrimSpace(v.ID) == "" {
			continue
		}
		a := Advisory{
			ID:        v.ID,
			Summary:   v.Summary,
			Withdrawn: strings.TrimSpace(v.Withdrawn) != "",
			Modified:  v.Modified,
		}
		aliases := append([]string(nil), v.Aliases...)
		sort.Strings(aliases)
		a.Aliases = aliases
		for _, ref := range v.References {
			if ref.URL != "" {
				a.References = append(a.References, ref.URL)
			}
		}
		if s := strings.ToUpper(strings.TrimSpace(v.DatabaseSpecific.Severity)); s != "" {
			a.Severity = s
			a.SeveritySource = "database_specific.severity"
		}
		if a.Severity == "" {
			for _, s := range v.Severity {
				if strings.EqualFold(s.Type, "CVSS_V3") && s.Score != "" {
					// The provider supplied a vector but no normalized level; record
					// that severity exists without inventing a level.
					a.SeveritySource = "CVSS_V3_VECTOR_PRESENT"
					break
				}
			}
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Merge combines provider results conservatively: any unavailable provider makes the
// aggregate unavailable, and any advisory found is retained.
func Merge(results ...Result) Result {
	if len(results) == 0 {
		return Result{Status: StatusUnavailable, Explanation: "no vulnerability provider configured"}
	}
	out := results[0]
	out.Advisories = nil
	seen := map[string]struct{}{}
	unavailable := false
	incomplete := false
	for _, r := range results {
		switch r.Status {
		case StatusUnavailable:
			unavailable = true
		case StatusIncomplete:
			incomplete = true
		}
		for _, a := range r.Advisories {
			if _, dup := seen[a.ID]; dup {
				continue
			}
			seen[a.ID] = struct{}{}
			out.Advisories = append(out.Advisories, a)
		}
	}
	sort.Slice(out.Advisories, func(i, j int) bool { return out.Advisories[i].ID < out.Advisories[j].ID })
	switch {
	case unavailable:
		out.Status = StatusUnavailable
		out.Explanation = "at least one vulnerability provider was unavailable"
	case incomplete:
		out.Status = StatusIncomplete
		out.Explanation = "at least one vulnerability provider returned incomplete information"
	case len(out.Advisories) > 0:
		out.Status = StatusFound
		out.Explanation = fmt.Sprintf("%d advisory record(s) found", len(out.Advisories))
	default:
		out.Status = StatusNone
		out.Explanation = "no matching advisories from configured providers"
	}
	return out
}
