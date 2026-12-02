package vuln_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/vuln"
)

func TestOSVQueryClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/query" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch {
		case strings.Contains(r.URL.RawQuery, "unused"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			var req struct {
				Version string `json:"version"`
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			}
			_ = jsonDecode(r, &req)
			if req.Package.Ecosystem != "npm" || req.Package.Name != "pkg" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.Version == "9.9.9" {
				_, _ = w.Write([]byte(`{"vulns":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"vulns":[
              {"id":"OSV-1","summary":"bad","aliases":["CVE-1"],"database_specific":{"severity":"HIGH"},
               "references":[{"type":"ADVISORY","url":"https://example.test/1"}]},
              {"id":"OSV-2","summary":"withdrawn","withdrawn":"2026-01-01T00:00:00Z"},
              {"id":"","summary":"unnamed"}
            ]}`))
		}
	}))
	defer srv.Close()

	p, err := vuln.NewOSVProvider(vuln.OSVOptions{
		BaseURL: srv.URL, AllowInsecureHTTP: true, Timeout: 2 * time.Second, MaxResponseBytes: 1 << 16,
		Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Query(context.Background(), "npm", "pkg", "1.0.0")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if res.Status != vuln.StatusFound || len(res.Advisories) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Advisories[0].ID != "OSV-1" || res.Advisories[0].Severity != "HIGH" {
		t.Fatalf("unnormalized advisory: %+v", res.Advisories[0])
	}
	if res.MaxSeverity() != "HIGH" || res.ActiveCount() != 1 {
		t.Fatalf("severity/withdrawn handling wrong: %q %d", res.MaxSeverity(), res.ActiveCount())
	}
	if res.RetrievedAt == "" {
		t.Fatal("retrieval time missing")
	}

	res, err = p.Query(context.Background(), "npm", "pkg", "9.9.9")
	if err != nil || res.Status != vuln.StatusNone || len(res.Advisories) != 0 {
		t.Fatalf("expected no advisories, got %+v err=%v", res, err)
	}

	if _, err := p.Query(context.Background(), "rubygems", "pkg", "1.0.0"); err == nil {
		t.Fatal("expected unsupported ecosystem error")
	}
	if _, err := p.Query(context.Background(), "npm", "", "1.0.0"); err == nil {
		t.Fatal("expected missing name error")
	}
}

func jsonDecode(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func TestOSVTransportAndSizeFailures(t *testing.T) {
	if _, err := vuln.NewOSVProvider(vuln.OSVOptions{BaseURL: "http://api.osv.dev"}); err == nil {
		t.Fatal("expected https enforcement")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulns":[` + strings.Repeat(" ", 4096) + `]}`))
	}))
	defer srv.Close()
	p, err := vuln.NewOSVProvider(vuln.OSVOptions{BaseURL: srv.URL, AllowInsecureHTTP: true, MaxResponseBytes: 128})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Query(context.Background(), "npm", "pkg", "1.0.0")
	if err == nil || res.Status != vuln.StatusIncomplete {
		t.Fatalf("expected oversized response classification, got %+v err=%v", res, err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	p2, _ := vuln.NewOSVProvider(vuln.OSVOptions{BaseURL: bad.URL, AllowInsecureHTTP: true})
	res, err = p2.Query(context.Background(), "npm", "pkg", "1.0.0")
	if err == nil || res.Status != vuln.StatusUnavailable {
		t.Fatalf("expected unavailable classification, got %+v err=%v", res, err)
	}
}

func TestFixtureProviderAndMerge(t *testing.T) {
	f := vuln.NewFixtureProvider("fixture", map[string]vuln.Result{
		"npm/pkg@1.0.0": {Status: vuln.StatusFound, Advisories: []vuln.Advisory{{ID: "A", Severity: "LOW"}}},
	})
	res, err := f.Query(context.Background(), "npm", "pkg", "1.0.0")
	if err != nil || res.Status != vuln.StatusFound || res.Provider != "fixture" {
		t.Fatalf("fixture query: %+v %v", res, err)
	}
	none, _ := f.Query(context.Background(), "npm", "other", "1.0.0")
	if none.Status != vuln.StatusNone {
		t.Fatalf("expected none, got %+v", none)
	}

	unavailable := vuln.Result{Status: vuln.StatusUnavailable}
	merged := vuln.Merge(res, unavailable)
	if merged.Status != vuln.StatusUnavailable || len(merged.Advisories) != 1 {
		t.Fatalf("unavailable provider must dominate: %+v", merged)
	}
	merged = vuln.Merge(vuln.Result{Status: vuln.StatusNone}, vuln.Result{Status: vuln.StatusNone})
	if merged.Status != vuln.StatusNone {
		t.Fatalf("expected none, got %+v", merged)
	}
	merged = vuln.Merge(vuln.Result{Status: vuln.StatusIncomplete})
	if merged.Status != vuln.StatusIncomplete {
		t.Fatalf("expected incomplete, got %+v", merged)
	}
	if merged := vuln.Merge(); merged.Status != vuln.StatusUnavailable {
		t.Fatalf("no providers must be unavailable: %+v", merged)
	}
}
