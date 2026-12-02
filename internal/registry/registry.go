// Package registry provides bounded, non-installing PyPI and npm metadata clients.
package registry

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	EcosystemPyPI = "pypi"
	EcosystemNPM  = "npm"

	DefaultPyPIBaseURL = "https://pypi.org"
	DefaultNPMBaseURL  = "https://registry.npmjs.org"
)

var (
	ErrInvalidPackageName  = errors.New("invalid package identifier")
	ErrPackageNotFound     = errors.New("package not found")
	ErrVersionNotFound     = errors.New("package version not found")
	ErrRegistryUnavailable = errors.New("registry unavailable")
	ErrInvalidResponse     = errors.New("invalid registry metadata response")
	ErrRedirectBlocked     = errors.New("registry redirect blocked by destination policy")

	pypiNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	pypiRunRegexp  = regexp.MustCompile(`[-_.]+`)
	npmNameRegexp  = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)
)

// Artifact describes one exact downloadable distribution file reported by a registry.
// Digests are the registry-declared values; verification happens in internal/artifact.
type Artifact struct {
	Filename string `json:"filename"`
	// Kind is ecosystem-specific: wheel, sdist, tarball.
	Kind string `json:"kind,omitempty"`
	URL  string `json:"url"`
	// Integrity is raw Subresource-Integrity metadata (npm dist.integrity).
	Integrity string `json:"integrity,omitempty"`
	// Digests maps algorithm -> lowercase hex as declared by the registry.
	Digests        map[string]string `json:"digests,omitempty"`
	Size           int64             `json:"size,omitempty"`
	RequiresPython string            `json:"requires_python,omitempty"`
	Yanked         bool              `json:"yanked,omitempty"`
	Attestation    bool              `json:"attestation_present,omitempty"`
}

// Dependency is one declared dependency edge from a resolved package version.
type Dependency struct {
	Name       string `json:"name"`
	Constraint string `json:"constraint,omitempty"`
	// Kind is runtime, optional, peer, build or unknown.
	Kind   string `json:"kind"`
	Marker string `json:"marker,omitempty"`
}

// PackageMetadata represents normalized registry metadata without downloading package archives.
type PackageMetadata struct {
	Ecosystem     string `json:"ecosystem"`
	RequestedName string `json:"requested_name"`
	CanonicalName string `json:"canonical_name"`
	RequestedVer  string `json:"requested_version,omitempty"`
	ResolvedVer   string `json:"resolved_version,omitempty"`
	Exists        bool   `json:"exists"`
	VersionExists bool   `json:"version_exists"`
	Yanked        bool   `json:"yanked,omitempty"`
	Deprecated    string `json:"deprecated,omitempty"`
	// PackageCreatedAtUTC is the package's first known release timestamp.
	PackageCreatedAtUTC *time.Time `json:"package_created_at_utc,omitempty"`
	// VersionPublishedAtUTC is the resolved version's own release timestamp.
	VersionPublishedAtUTC *time.Time `json:"version_published_at_utc,omitempty"`
	// PublishedAtUTC is retained for compatibility: version time when known, else
	// the package creation time.
	PublishedAtUTC *time.Time `json:"published_at_utc,omitempty"`
	RegistryURL    string     `json:"registry_url"`
	// Artifacts are the exact distribution files for the resolved version, when the
	// registry reports them. Absence is meaningful: it is not evidence of integrity.
	Artifacts []Artifact `json:"artifacts,omitempty"`
	// Dependencies are declared edges only. They do not form a verified graph.
	Dependencies []Dependency `json:"dependencies,omitempty"`
	// HasInstallScript reports npm lifecycle install scripts (preinstall/install/postinstall).
	HasInstallScript bool     `json:"has_install_script,omitempty"`
	InstallScripts   []string `json:"install_scripts,omitempty"`
	RequiresPython   string   `json:"requires_python,omitempty"`
	// AttestationPresent only records that the registry exposes attestation
	// metadata; it is never treated as verification.
	AttestationPresent bool `json:"attestation_present,omitempty"`
	// ArtifactsError records why exact artifact files could not be retrieved. It is
	// evidence of a gap, never a reason to allow installation.
	ArtifactsError string `json:"artifacts_error,omitempty"`
}

// Client fetches metadata from a single ecosystem registry.
type Client interface {
	Ecosystem() string
	FetchMetadata(ctx context.Context, name, version string) (PackageMetadata, error)
}

// NormalizePackageName validates and canonicalizes an ecosystem-specific package identifier.
func NormalizePackageName(ecosystem, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 214 {
		return "", ErrInvalidPackageName
	}
	if strings.ContainsAny(trimmed, "\\?#& \t\r\n") {
		return "", ErrInvalidPackageName
	}
	switch ecosystem {
	case EcosystemPyPI:
		if strings.Contains(trimmed, "/") || trimmed == "." || trimmed == ".." {
			return "", ErrInvalidPackageName
		}
		if !pypiNameRegexp.MatchString(trimmed) {
			return "", fmt.Errorf("%w: invalid PyPI name %q", ErrInvalidPackageName, raw)
		}
		norm := strings.ToLower(trimmed)
		return pypiRunRegexp.ReplaceAllString(norm, "-"), nil
	case EcosystemNPM:
		if strings.Contains(trimmed, "..") {
			return "", ErrInvalidPackageName
		}
		if !npmNameRegexp.MatchString(trimmed) {
			return "", fmt.Errorf("%w: invalid npm name %q", ErrInvalidPackageName, raw)
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("unsupported ecosystem %q", ecosystem)
	}
}

// Options configures bounded registry HTTP clients.
type Options struct {
	BaseURL           string
	Timeout           time.Duration
	MaxResponseBytes  int64
	HTTPClient        *http.Client
	AllowInsecureHTTP bool // Intended strictly for local mock httptest servers in tests.
}

type httpFetcher struct {
	baseURL          *url.URL
	client           *http.Client
	maxResponseBytes int64
}

func newHTTPFetcher(defaultBase string, opts Options) (*httpFetcher, error) {
	rawBase := strings.TrimSpace(opts.BaseURL)
	if rawBase == "" {
		rawBase = defaultBase
	}
	u, err := url.Parse(rawBase)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid registry base URL %q", rawBase)
	}
	if u.Scheme != "https" && !(opts.AllowInsecureHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("registry URL must use https (got %q)", u.Scheme)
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
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			MaxIdleConns:          8,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: timeout,
		}
		client = &http.Client{
			Timeout:   timeout,
			Transport: tr,
		}
	}
	// Wrap CheckRedirect to prevent redirecting to unauthorized hosts or schemes.
	wrapped := *client
	origCheck := client.CheckRedirect
	allowedHost := strings.ToLower(u.Host)
	allowedScheme := u.Scheme
	wrapped.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("%w: too many redirects", ErrRedirectBlocked)
		}
		if req.URL.Scheme != allowedScheme || strings.ToLower(req.URL.Host) != allowedHost {
			return fmt.Errorf("%w: cross-origin redirect to %s://%s forbidden", ErrRedirectBlocked, req.URL.Scheme, req.URL.Host)
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}

	return &httpFetcher{
		baseURL:          u,
		client:           &wrapped,
		maxResponseBytes: maxBytes,
	}, nil
}

func (f *httpFetcher) getJSON(ctx context.Context, rawPath string, accept string) ([]byte, int, string, error) {
	target := *f.baseURL
	basePath := strings.TrimRight(f.baseURL.Path, "/")
	unescaped, err := url.PathUnescape(rawPath)
	if err != nil {
		return nil, 0, f.baseURL.String(), fmt.Errorf("%w: %v", ErrInvalidPackageName, err)
	}
	target.Path = basePath + unescaped
	target.RawPath = basePath + rawPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, target.String(), err
	}
	req.Header.Set("User-Agent", "KERNVEIL-SupplyChain-Gatekeeper/0.1")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectBlocked) {
			return nil, 0, target.String(), err
		}
		return nil, 0, target.String(), fmt.Errorf("%w: %v", ErrRegistryUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.StatusCode, target.String(), ErrPackageNotFound
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, resp.StatusCode, target.String(), fmt.Errorf("%w: HTTP %d", ErrRegistryUnavailable, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, target.String(), fmt.Errorf("%w: unexpected HTTP %d", ErrRegistryUnavailable, resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, f.maxResponseBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.StatusCode, target.String(), fmt.Errorf("%w: read body: %v", ErrRegistryUnavailable, err)
	}
	if int64(len(body)) > f.maxResponseBytes {
		return nil, resp.StatusCode, target.String(), fmt.Errorf("%w: response exceeded %d bytes", ErrInvalidResponse, f.maxResponseBytes)
	}
	return body, resp.StatusCode, target.String(), nil
}

// PyPIClient queries PyPI's JSON metadata API (/pypi/<name>/json).
type PyPIClient struct {
	fetcher *httpFetcher
}

// NewPyPIClient constructs a bounded PyPI metadata client.
func NewPyPIClient(opts Options) (*PyPIClient, error) {
	f, err := newHTTPFetcher(DefaultPyPIBaseURL, opts)
	if err != nil {
		return nil, err
	}
	return &PyPIClient{fetcher: f}, nil
}

func (c *PyPIClient) Ecosystem() string { return EcosystemPyPI }

func (c *PyPIClient) FetchMetadata(ctx context.Context, name, version string) (PackageMetadata, error) {
	canon, err := NormalizePackageName(EcosystemPyPI, name)
	if err != nil {
		return PackageMetadata{}, err
	}
	path := "/pypi/" + url.PathEscape(canon) + "/json"
	body, _, reqURL, err := c.fetcher.getJSON(ctx, path, "application/json")
	if err != nil {
		return PackageMetadata{
			Ecosystem:     EcosystemPyPI,
			RequestedName: name,
			CanonicalName: canon,
			RequestedVer:  version,
			RegistryURL:   reqURL,
		}, err
	}

	var payload struct {
		Info struct {
			Name           string   `json:"name"`
			Version        string   `json:"version"`
			Yanked         bool     `json:"yanked"`
			RequiresDist   []string `json:"requires_dist"`
			RequiresPython string   `json:"requires_python"`
		} `json:"info"`
		Releases map[string][]struct {
			UploadTimeISO8601 string `json:"upload_time_iso_8601"`
			UploadTime        string `json:"upload_time"`
			Yanked            bool   `json:"yanked"`
		} `json:"releases"`
		Urls []pypiFile `json:"urls"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return PackageMetadata{Ecosystem: EcosystemPyPI, RequestedName: name, CanonicalName: canon, RegistryURL: reqURL},
			fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	if payload.Info.Name == "" {
		return PackageMetadata{Ecosystem: EcosystemPyPI, RequestedName: name, CanonicalName: canon, RegistryURL: reqURL},
			fmt.Errorf("%w: missing info.name", ErrInvalidResponse)
	}

	targetVer := strings.TrimSpace(version)
	if targetVer == "" {
		targetVer = payload.Info.Version
	}
	files, ok := payload.Releases[targetVer]
	if !ok && version != "" {
		return PackageMetadata{
			Ecosystem:     EcosystemPyPI,
			RequestedName: name,
			CanonicalName: canon,
			RequestedVer:  version,
			Exists:        true,
			VersionExists: false,
			RegistryURL:   reqURL,
		}, ErrVersionNotFound
	}

	var earliestVersion *time.Time
	yanked := payload.Info.Yanked
	if len(files) > 0 {
		allYanked := true
		for _, f := range files {
			if !f.Yanked {
				allYanked = false
			}
			tsStr := f.UploadTimeISO8601
			if tsStr == "" && f.UploadTime != "" {
				tsStr = f.UploadTime + "Z"
			}
			if tsStr != "" {
				if parsed, pErr := time.Parse(time.RFC3339Nano, tsStr); pErr == nil {
					utc := parsed.UTC()
					if earliestVersion == nil || utc.Before(*earliestVersion) {
						earliestVersion = &utc
					}
				}
			}
		}
		yanked = allYanked
	}

	// Package creation is the earliest upload across every release the registry reports.
	var earliestPackage *time.Time
	for _, relFiles := range payload.Releases {
		for _, f := range relFiles {
			tsStr := f.UploadTimeISO8601
			if tsStr == "" && f.UploadTime != "" {
				tsStr = f.UploadTime + "Z"
			}
			if tsStr == "" {
				continue
			}
			parsed, pErr := time.Parse(time.RFC3339Nano, tsStr)
			if pErr != nil {
				continue
			}
			utc := parsed.UTC()
			if earliestPackage == nil || utc.Before(*earliestPackage) {
				earliestPackage = &utc
			}
		}
	}

	published := earliestVersion
	if published == nil {
		published = earliestPackage
	}

	var artifacts []Artifact
	artifactErr := ""
	if strings.TrimSpace(version) != "" {
		// The project-level JSON only lists files for the latest release, so a pinned
		// version requires its own bounded request. Failure to obtain artifact files
		// does not invalidate the version metadata, but it is recorded so a policy that
		// requires artifact digests fails closed instead of assuming safety.
		arts, aErr := c.fetchVersionArtifacts(ctx, canon, targetVer)
		if aErr != nil {
			artifactErr = aErr.Error()
		} else {
			artifacts = arts
		}
	} else {
		artifacts = convertPyPIFiles(payload.Urls)
	}

	deps := make([]Dependency, 0, len(payload.Info.RequiresDist))
	for _, raw := range payload.Info.RequiresDist {
		if dep, ok := parsePyPIDependency(raw); ok {
			deps = append(deps, dep)
		}
	}

	return PackageMetadata{
		Ecosystem:             EcosystemPyPI,
		RequestedName:         name,
		CanonicalName:         canon,
		RequestedVer:          version,
		ResolvedVer:           targetVer,
		Exists:                true,
		VersionExists:         ok || targetVer == payload.Info.Version,
		Yanked:                yanked,
		PackageCreatedAtUTC:   earliestPackage,
		VersionPublishedAtUTC: earliestVersion,
		PublishedAtUTC:        published,
		RegistryURL:           reqURL,
		Artifacts:             artifacts,
		ArtifactsError:        artifactErr,
		Dependencies:          deps,
		RequiresPython:        payload.Info.RequiresPython,
	}, nil
}

type pypiFile struct {
	Filename       string            `json:"filename"`
	Packagetype    string            `json:"packagetype"`
	URL            string            `json:"url"`
	Digests        map[string]string `json:"digests"`
	Size           int64             `json:"size"`
	RequiresPython string            `json:"requires_python"`
	Yanked         bool              `json:"yanked"`
	Provenance     json.RawMessage   `json:"provenance"`
}

func convertPyPIFiles(files []pypiFile) []Artifact {
	out := make([]Artifact, 0, len(files))
	for _, f := range files {
		digests := map[string]string{}
		for _, algo := range []string{"sha256", "sha512"} {
			if v, ok := f.Digests[algo]; ok {
				digests[algo] = strings.ToLower(strings.TrimSpace(v))
			}
		}
		out = append(out, Artifact{
			Filename:       f.Filename,
			Kind:           f.Packagetype,
			URL:            f.URL,
			Digests:        digests,
			Size:           f.Size,
			RequiresPython: f.RequiresPython,
			Yanked:         f.Yanked,
			Attestation:    len(bytesTrimSpace(f.Provenance)) > 0,
		})
	}
	return out
}

func bytesTrimSpace(raw json.RawMessage) []byte {
	trimmed := make([]byte, 0, len(raw))
	for _, b := range raw {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			trimmed = append(trimmed, b)
		}
	}
	if len(trimmed) == 2 && string(trimmed) == "{}" {
		return nil
	}
	return trimmed
}

// fetchVersionArtifacts retrieves the exact distribution files for one pinned PyPI version.
func (c *PyPIClient) fetchVersionArtifacts(ctx context.Context, canon, version string) ([]Artifact, error) {
	path := "/pypi/" + url.PathEscape(canon) + "/" + url.PathEscape(version) + "/json"
	body, _, _, err := c.fetcher.getJSON(ctx, path, "application/json")
	if err != nil {
		if errors.Is(err, ErrPackageNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrVersionNotFound, version)
		}
		return nil, err
	}
	var payload struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Urls []pypiFile `json:"urls"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	if payload.Info.Version != version {
		return nil, fmt.Errorf("%w: version endpoint returned %q for request %q", ErrInvalidResponse, payload.Info.Version, version)
	}
	if len(payload.Urls) == 0 {
		return nil, fmt.Errorf("%w: version %s has no distribution files", ErrInvalidResponse, version)
	}
	return convertPyPIFiles(payload.Urls), nil
}

// parsePyPIDependency parses one PEP 508 requirement into a declared dependency edge.
func parsePyPIDependency(raw string) (Dependency, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Dependency{}, false
	}
	dep := Dependency{Kind: "runtime"}
	if i := strings.IndexByte(s, ';'); i >= 0 {
		dep.Marker = strings.TrimSpace(s[i+1:])
		s = strings.TrimSpace(s[:i])
	}
	if i := strings.Index(s, " @ "); i > 0 {
		dep.Name = strings.TrimSpace(s[:i])
		dep.Constraint = strings.TrimSpace(s[i+3:])
		dep.Kind = "url"
		return dep, dep.Name != ""
	}
	name := s
	constraint := ""
	for i, r := range s {
		switch r {
		case '<', '>', '=', '!', '~', ' ':
			name = s[:i]
			constraint = strings.TrimSpace(s[i:])
			goto parsed
		}
	}
parsed:
	if j := strings.IndexByte(name, '['); j >= 0 {
		name = name[:j]
	}
	dep.Name = strings.TrimSpace(name)
	dep.Constraint = constraint
	return dep, dep.Name != ""
}

// NPMClient queries the npm registry metadata API (/<encoded_name>).
type NPMClient struct {
	fetcher *httpFetcher
}

// NewNPMClient constructs a bounded npm metadata client.
func NewNPMClient(opts Options) (*NPMClient, error) {
	f, err := newHTTPFetcher(DefaultNPMBaseURL, opts)
	if err != nil {
		return nil, err
	}
	return &NPMClient{fetcher: f}, nil
}

func (c *NPMClient) Ecosystem() string { return EcosystemNPM }

func (c *NPMClient) FetchMetadata(ctx context.Context, name, version string) (PackageMetadata, error) {
	canon, err := NormalizePackageName(EcosystemNPM, name)
	if err != nil {
		return PackageMetadata{}, err
	}
	// Encode scoped packages safely (@scope/name -> @scope%2Fname).
	encoded := strings.ReplaceAll(canon, "/", "%2F")
	path := "/" + encoded
	body, _, reqURL, err := c.fetcher.getJSON(ctx, path, "application/json")
	if err != nil {
		return PackageMetadata{
			Ecosystem:     EcosystemNPM,
			RequestedName: name,
			CanonicalName: canon,
			RequestedVer:  version,
			RegistryURL:   reqURL,
		}, err
	}

	var payload struct {
		Name     string            `json:"name"`
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Deprecated           string            `json:"deprecated"`
			Dependencies         map[string]string `json:"dependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			PeerDependencies     map[string]string `json:"peerDependencies"`
			HasInstallScript     bool              `json:"hasInstallScript"`
			Scripts              map[string]string `json:"scripts"`
			Engines              struct {
				Node string `json:"node"`
			} `json:"engines"`
			Dist struct {
				Tarball      string `json:"tarball"`
				Integrity    string `json:"integrity"`
				Shasum       string `json:"shasum"`
				UnpackedSize int64  `json:"unpackedSize"`
				Attestations *struct {
					URL         string          `json:"url"`
					Provenance  json.RawMessage `json:"provenance"`
					PredicateTy string          `json:"predicateType"`
				} `json:"attestations"`
			} `json:"dist"`
		} `json:"versions"`
		Time map[string]string `json:"time"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return PackageMetadata{Ecosystem: EcosystemNPM, RequestedName: name, CanonicalName: canon, RegistryURL: reqURL},
			fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	if payload.Name == "" {
		return PackageMetadata{Ecosystem: EcosystemNPM, RequestedName: name, CanonicalName: canon, RegistryURL: reqURL},
			fmt.Errorf("%w: missing package name", ErrInvalidResponse)
	}

	targetVer := strings.TrimSpace(version)
	if targetVer == "" {
		targetVer = payload.DistTags["latest"]
	}
	verMeta, verOK := payload.Versions[targetVer]
	if !verOK && version != "" {
		return PackageMetadata{
			Ecosystem:     EcosystemNPM,
			RequestedName: name,
			CanonicalName: canon,
			RequestedVer:  version,
			Exists:        true,
			VersionExists: false,
			RegistryURL:   reqURL,
		}, ErrVersionNotFound
	}

	var versionPublished *time.Time
	if targetVer != "" {
		if tsStr, ok := payload.Time[targetVer]; ok && tsStr != "" {
			if parsed, pErr := time.Parse(time.RFC3339Nano, tsStr); pErr == nil {
				utc := parsed.UTC()
				versionPublished = &utc
			}
		}
	}
	var packageCreated *time.Time
	if createdStr, ok := payload.Time["created"]; ok && createdStr != "" {
		if parsed, pErr := time.Parse(time.RFC3339Nano, createdStr); pErr == nil {
			utc := parsed.UTC()
			packageCreated = &utc
		}
	}

	published := versionPublished
	if published == nil {
		published = packageCreated
	}

	var artifacts []Artifact
	var deps []Dependency
	var installScripts []string
	attestation := false
	if verOK {
		digests := map[string]string{}
		if verMeta.Dist.Shasum != "" {
			digests["sha1"] = strings.ToLower(strings.TrimSpace(verMeta.Dist.Shasum))
		}
		if verMeta.Dist.Tarball != "" {
			artifacts = append(artifacts, Artifact{
				Filename:    npmTarballFilename(canon, targetVer),
				Kind:        "tarball",
				URL:         verMeta.Dist.Tarball,
				Integrity:   strings.TrimSpace(verMeta.Dist.Integrity),
				Digests:     digests,
				Size:        verMeta.Dist.UnpackedSize,
				Attestation: verMeta.Dist.Attestations != nil,
			})
		}
		attestation = verMeta.Dist.Attestations != nil
		for n, c := range verMeta.Dependencies {
			deps = append(deps, Dependency{Name: n, Constraint: c, Kind: "runtime"})
		}
		for n, c := range verMeta.OptionalDependencies {
			deps = append(deps, Dependency{Name: n, Constraint: c, Kind: "optional"})
		}
		for n, c := range verMeta.PeerDependencies {
			deps = append(deps, Dependency{Name: n, Constraint: c, Kind: "peer"})
		}
		sort.Slice(deps, func(i, j int) bool {
			if deps[i].Kind != deps[j].Kind {
				return deps[i].Kind < deps[j].Kind
			}
			return deps[i].Name < deps[j].Name
		})
		for _, hook := range []string{"preinstall", "install", "postinstall"} {
			if _, ok := verMeta.Scripts[hook]; ok {
				installScripts = append(installScripts, hook)
			}
		}
		if verMeta.HasInstallScript && len(installScripts) == 0 {
			installScripts = append(installScripts, "install")
		}
	}

	return PackageMetadata{
		Ecosystem:             EcosystemNPM,
		RequestedName:         name,
		CanonicalName:         canon,
		RequestedVer:          version,
		ResolvedVer:           targetVer,
		Exists:                true,
		VersionExists:         verOK,
		Deprecated:            verMeta.Deprecated,
		PackageCreatedAtUTC:   packageCreated,
		VersionPublishedAtUTC: versionPublished,
		PublishedAtUTC:        published,
		RegistryURL:           reqURL,
		Artifacts:             artifacts,
		Dependencies:          deps,
		HasInstallScript:      len(installScripts) > 0,
		InstallScripts:        installScripts,
		AttestationPresent:    attestation,
	}, nil
}

func npmTarballFilename(name, version string) string {
	return strings.ReplaceAll(name, "@", "") + "-" + version + ".tgz"
}
