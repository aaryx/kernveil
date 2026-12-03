package registry_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kernveil/kernveil/internal/registry"
)

func TestPyPIAndNPMClients_CompleteEdgeCasesAndFailures(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/pypi/requests/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"info": {"name":"requests","version":"2.32.3","yanked":false,"requires_python":">=3.8","requires_dist":["urllib3 (<3,>=1.21.1); extra == 'socks'","certifi>=2017.4.17"]},
			"releases": {
				"2.32.3": [{"upload_time_iso_8601":"2024-05-29T10:00:00Z","yanked":false}],
				"1.0.0": [{"upload_time":"2012-12-17T00:00:00","yanked":true}]
			},
			"urls": [{"filename":"requests-2.32.3-py3-none-any.whl","packagetype":"bdist_wheel","url":"https://files.pythonhosted.org/requests.whl","digests":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"size":64}]
		}`))
	})
	mux.HandleFunc("/pypi/requests/2.32.3/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"name":"requests","version":"2.32.3"},"urls":[{"filename":"requests-2.32.3-py3-none-any.whl","packagetype":"bdist_wheel","url":"https://files.pythonhosted.org/requests.whl","digests":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"size":64}]}`))
	})
	mux.HandleFunc("/pypi/empty-name/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"name":""}}`))
	})
	mux.HandleFunc("/pypi/bad-json/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{not json`))
	})
	mux.HandleFunc("/pypi/rate-limit/json", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	mux.HandleFunc("/pypi/redir/json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/pypi/redir/json", http.StatusFound)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	py, err := registry.NewPyPIClient(registry.Options{BaseURL: srv.URL, AllowInsecureHTTP: true, MaxResponseBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if py.Ecosystem() != registry.EcosystemPyPI {
		t.Fatalf("unexpected ecosystem %s", py.Ecosystem())
	}
	meta, err := py.FetchMetadata(context.Background(), "requests", "2.32.3")
	if err != nil || !meta.Exists || !meta.VersionExists || len(meta.Artifacts) == 0 || len(meta.Dependencies) < 2 {
		t.Fatalf("expected rich PyPI metadata, got err=%v meta=%+v", err, meta)
	}
	if _, err := py.FetchMetadata(context.Background(), "requests", "9.9.9"); !errors.Is(err, registry.ErrVersionNotFound) {
		t.Fatalf("expected ErrVersionNotFound, got %v", err)
	}
	for _, tc := range []struct {
		name string
		want error
	}{
		{"missing-pkg", registry.ErrPackageNotFound},
		{"empty-name", registry.ErrInvalidResponse},
		{"bad-json", registry.ErrInvalidResponse},
		{"rate-limit", registry.ErrRegistryUnavailable},
		{"redir", registry.ErrRedirectBlocked},
		{"bad name!", registry.ErrInvalidPackageName},
	} {
		if _, err := py.FetchMetadata(context.Background(), tc.name, ""); !errors.Is(err, tc.want) {
			t.Fatalf("pkg %s: expected %v, got %v", tc.name, tc.want, err)
		}
	}

	// Default PyPIClient/NPMClient construction (HTTPS required when AllowInsecureHTTP=false).
	if _, err := registry.NewPyPIClient(registry.Options{BaseURL: "http://pypi.org"}); err == nil {
		t.Fatal("expected http refusal without AllowInsecureHTTP")
	}
	if _, err := registry.NewPyPIClient(registry.Options{BaseURL: "://bad"}); err == nil {
		t.Fatal("expected invalid URL error")
	}
	npmDef, err := registry.NewNPMClient(registry.Options{})
	if err != nil || npmDef.Ecosystem() != registry.EcosystemNPM {
		t.Fatalf("default npm client failed: %v", err)
	}
	for _, invalid := range []struct{ eco, name string }{
		{"pypi", ""}, {"pypi", "../evil"}, {"npm", ""}, {"npm", "BadCaps"}, {"npm", "@scope/.."}, {"unknown", "foo"},
	} {
		if _, err := registry.NormalizePackageName(invalid.eco, invalid.name); err == nil {
			t.Fatalf("expected invalid name error for (%s, %s)", invalid.eco, invalid.name)
		}
	}
}
