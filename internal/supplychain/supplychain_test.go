package supplychain_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/registry"
	"github.com/kernveil/kernveil/internal/supplychain"
)

func TestNormalizePackageName(t *testing.T) {
	got, err := registry.NormalizePackageName(registry.EcosystemPyPI, "My_Pkg..Name")
	if err != nil || got != "my-pkg-name" {
		t.Fatalf("PEP 503 normalization got %q err=%v", got, err)
	}
	if _, err := registry.NormalizePackageName(registry.EcosystemPyPI, "../evil"); err == nil {
		t.Fatalf("expected path traversal rejection")
	}
	npmGot, err := registry.NormalizePackageName(registry.EcosystemNPM, "@scope/pkg-name")
	if err != nil || npmGot != "@scope/pkg-name" {
		t.Fatalf("npm valid scoped got %q err=%v", npmGot, err)
	}
}

func TestChecker_MockRegistriesAndAgePolicy(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	oldTS := now.Add(-120 * 24 * time.Hour).Format(time.RFC3339)
	recentTS := now.Add(-15 * 24 * time.Hour).Format(time.RFC3339)
	boundaryTS := now.Add(-90 * 24 * time.Hour).Format(time.RFC3339)

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"name":"evil","version":"1.0.0"},"releases":{"1.0.0":[{"upload_time_iso_8601":"2020-01-01T00:00:00Z"}]}}`))
	}))
	defer redirectTarget.Close()

	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/requests/json":
			fmt.Fprintf(w, `{"info":{"name":"requests","version":"2.32.0"},"releases":{"2.32.0":[{"upload_time_iso_8601":%q}]}}`, oldTS)
		case "/pypi/fresh-slop/json":
			fmt.Fprintf(w, `{"info":{"name":"fresh-slop","version":"0.0.1"},"releases":{"0.0.1":[{"upload_time_iso_8601":%q}]}}`, recentTS)
		case "/pypi/boundary-pkg/json":
			fmt.Fprintf(w, `{"info":{"name":"boundary-pkg","version":"1.0.0"},"releases":{"1.0.0":[{"upload_time_iso_8601":%q}]}}`, boundaryTS)
		case "/pypi/no-ts/json":
			_, _ = w.Write([]byte(`{"info":{"name":"no-ts","version":"1.0.0"},"releases":{"1.0.0":[{}]}}`))
		case "/pypi/bad-json/json":
			_, _ = w.Write([]byte(`{not-json`))
		case "/pypi/server-down/json":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/pypi/slow-pkg/json":
			time.Sleep(300 * time.Millisecond)
			_, _ = w.Write([]byte(`{}`))
		case "/pypi/redir-pkg/json":
			http.Redirect(w, r, redirectTarget.URL+"/pypi/evil/json", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer pypiSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/express":
			fmt.Fprintf(w, `{"name":"express","dist-tags":{"latest":"4.21.0"},"versions":{"4.21.0":{}},"time":{"4.21.0":%q}}`, oldTS)
		case "/@corp%2Fui":
			fmt.Fprintf(w, `{"name":"@corp/ui","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{}},"time":{"1.0.0":%q}}`, oldTS)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer npmSrv.Close()

	pypiClient, err := registry.NewPyPIClient(registry.Options{
		BaseURL:           pypiSrv.URL,
		Timeout:           120 * time.Millisecond,
		MaxResponseBytes:  64 * 1024,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewPyPIClient: %v", err)
	}
	npmClient, err := registry.NewNPMClient(registry.Options{
		BaseURL:           npmSrv.URL,
		Timeout:           120 * time.Millisecond,
		MaxResponseBytes:  64 * 1024,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewNPMClient: %v", err)
	}

	scCfg := config.SupplyChainConfig{
		MinPackageAgeDays: 90,
		HTTPTimeoutMS:     120,
		MaxResponseBytes:  65536,
		PyPIAllowlist:     []string{"fresh-slop-allowlisted", "denied-and-allowed"},
		PyPIDenylist:      []string{"denied-and-allowed", "requests"},
	}
	// Make a test-only client without requests in denylist for normal requests check, plus explicit denylist check.
	scCfgNoReqDeny := scCfg
	scCfgNoReqDeny.PyPIDenylist = []string{"denied-and-allowed"}

	checker := supplychain.NewChecker(scCfgNoReqDeny, func() time.Time { return now }, pypiClient, npmClient)

	cases := []struct {
		name       string
		eco        string
		pkg        string
		ver        string
		wantAllow  bool
		wantStatus string
	}{
		{"aged_pypi_satisfied", "pypi", "Requests", "2.32.0", true, supplychain.StatusPolicySatisfied},
		{"boundary_90d_satisfied", "pypi", "boundary-pkg", "1.0.0", true, supplychain.StatusPolicySatisfied},
		{"recent_pypi_denied", "pypi", "fresh-slop", "0.0.1", false, supplychain.StatusPackageTooRecent},
		{"missing_pypi_pkg", "pypi", "nonexistent-hallucination", "", false, supplychain.StatusPackageNotFound},
		{"missing_pypi_ver", "pypi", "requests", "9.9.9", false, supplychain.StatusVersionNotFound},
		{"missing_timestamp_incomplete", "pypi", "no-ts", "1.0.0", false, supplychain.StatusMetadataIncomplete},
		{"malformed_json_invalid", "pypi", "bad-json", "", false, supplychain.StatusRegistryResponseInvalid},
		{"registry_503_unavailable", "pypi", "server-down", "", false, supplychain.StatusRegistryUnavailable},
		{"registry_timeout_unavailable", "pypi", "slow-pkg", "", false, supplychain.StatusRegistryUnavailable},
		{"redirect_blocked", "pypi", "redir-pkg", "", false, supplychain.StatusRegistryResponseInvalid},
		{"denylist_overrides_allowlist", "pypi", "denied-and-allowed", "", false, supplychain.StatusExplicitlyDenied},
		{"npm_express_satisfied", "npm", "express", "4.21.0", true, supplychain.StatusPolicySatisfied},
		{"npm_scoped_satisfied", "npm", "@corp/ui", "1.0.0", true, supplychain.StatusPolicySatisfied},
		{"npm_missing_pkg", "npm", "fake-slop-npm", "", false, supplychain.StatusPackageNotFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.Evaluate(context.Background(), tc.eco, tc.pkg, tc.ver)
			if res.Allowed != tc.wantAllow || res.Status != tc.wantStatus {
				t.Fatalf("got allowed=%v status=%s (expl=%s), want allowed=%v status=%s",
					res.Allowed, res.Status, res.Explanation, tc.wantAllow, tc.wantStatus)
			}
			if !strings.Contains(res.TrustDisclaimer, "age never proves trustworthiness") {
				t.Fatalf("missing honest trust disclaimer: %q", res.TrustDisclaimer)
			}
		})
	}
}

func BenchmarkSupplyChainEval(b *testing.B) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	ts := now.Add(-120 * 24 * time.Hour).Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"info":{"name":"requests","version":"2.32.0"},"releases":{"2.32.0":[{"upload_time_iso_8601":%q}]}}`, ts)
	}))
	defer srv.Close()

	client, err := registry.NewPyPIClient(registry.Options{
		BaseURL: srv.URL, Timeout: time.Second, MaxResponseBytes: 65536, AllowInsecureHTTP: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	checker := supplychain.NewChecker(config.DefaultConfig().SupplyChain, func() time.Time { return now }, client)
	b.ReportAllocs()
	for b.Loop() {
		res := checker.Evaluate(context.Background(), "pypi", "requests", "2.32.0")
		if !res.Allowed {
			b.Fatalf("expected allowed: %+v", res)
		}
	}
}
