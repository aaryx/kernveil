package registry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegistry_M081_PyPIEdgesAndBytesTrimSpace(t *testing.T) {
	if got := bytesTrimSpace([]byte("  { }  \n")); got != nil {
		t.Fatalf("expected nil for empty JSON object, got %q", string(got))
	}
	if dep, ok := parsePyPIDependency("my-dep @ https://example.com/a.whl; python_version < '3.12'"); !ok || dep.Kind != "url" || dep.Marker == "" {
		t.Fatalf("expected url dependency parse, got (%+v, %v)", dep, ok)
	}
	if _, ok := parsePyPIDependency("   "); ok {
		t.Fatal("expected blank dependency ignored")
	}

	// PyPI fetchVersionArtifacts mismatched version & empty urls errors.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/pkg-mismatch/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"version": "2.0.0"},
				"urls": []any{map[string]any{"filename": "x.whl"}},
			})
		case "/pypi/pkg-nourl/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"version": "1.0.0"},
				"urls": []any{},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewPyPIClient(Options{BaseURL: srv.URL, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.fetchVersionArtifacts(context.Background(), "pkg-mismatch", "1.0.0"); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse on version mismatch, got %v", err)
	}
	if _, err := c.fetchVersionArtifacts(context.Background(), "pkg-nourl", "1.0.0"); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse on empty urls, got %v", err)
	}
	if _, err := c.fetchVersionArtifacts(context.Background(), "missing", "1.0.0"); !errors.Is(err, ErrVersionNotFound) {
		t.Fatalf("expected ErrVersionNotFound on 404, got %v", err)
	}
}
