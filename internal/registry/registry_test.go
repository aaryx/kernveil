package registry_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/registry"
)

func TestRegistry_SecurityBoundariesAndBounds(t *testing.T) {
	// Reject http:// unless AllowInsecureHTTP is explicitly opted into.
	if _, err := registry.NewPyPIClient(registry.Options{BaseURL: "http://pypi.org"}); err == nil {
		t.Fatalf("expected non-HTTPS registry baseURL rejection")
	}
	if _, err := registry.NewNPMClient(registry.Options{BaseURL: "http://registry.npmjs.org"}); err == nil {
		t.Fatalf("expected non-HTTPS npm registry baseURL rejection")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/oversized/json":
			_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
		case "/pypi/rate-limit/json":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/npm-bad-time":
			_, _ = w.Write([]byte(`{"name":"npm-bad-time","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{}},"time":{}}`))
		case "/npm-yank-ver":
			_, _ = w.Write([]byte(`{"name":"npm-yank-ver","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{}},"time":{"1.0.0":"2020-01-01T00:00:00Z"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	pypi, err := registry.NewPyPIClient(registry.Options{
		BaseURL:           srv.URL,
		Timeout:           time.Second,
		MaxResponseBytes:  1024,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pypi.FetchMetadata(context.Background(), "oversized", ""); !errors.Is(err, registry.ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse on oversized body, got %v", err)
	}
	if _, err := pypi.FetchMetadata(context.Background(), "rate-limit", ""); !errors.Is(err, registry.ErrRegistryUnavailable) {
		t.Fatalf("expected ErrRegistryUnavailable on HTTP 429, got %v", err)
	}

	npm, err := registry.NewNPMClient(registry.Options{
		BaseURL:           srv.URL,
		Timeout:           time.Second,
		MaxResponseBytes:  4096,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := npm.FetchMetadata(context.Background(), "npm-bad-time", "")
	if err != nil || meta.PublishedAtUTC != nil {
		t.Fatalf("expected missing time metadata with nil PublishedAtUTC, got meta=%+v err=%v", meta, err)
	}
	if _, err := npm.FetchMetadata(context.Background(), "npm-yank-ver", "9.9.9"); !errors.Is(err, registry.ErrVersionNotFound) {
		t.Fatalf("expected ErrVersionNotFound, got %v", err)
	}
}

func TestRegistry_ClassifiesUpstreamFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/missing/json":
			w.WriteHeader(http.StatusNotFound)
		case "/pypi/bad/json":
			_, _ = w.Write([]byte(`{"info":`))
		case "/pypi/boom/json":
			w.WriteHeader(http.StatusInternalServerError)
		case "/pypi/slow/json":
			time.Sleep(200 * time.Millisecond)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := registry.NewPyPIClient(registry.Options{
		BaseURL: srv.URL, Timeout: 50 * time.Millisecond, MaxResponseBytes: 4096, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name string
		want error
	}{
		{"missing", registry.ErrPackageNotFound},
		{"bad", registry.ErrInvalidResponse},
		{"boom", registry.ErrRegistryUnavailable},
		{"slow", registry.ErrRegistryUnavailable},
	}
	for _, tc := range checks {
		if _, err := client.FetchMetadata(context.Background(), tc.name, ""); !errors.Is(err, tc.want) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.want, err)
		}
	}
}

func FuzzNormalizePackageName(f *testing.F) {
	f.Add("pypi", "My_Pkg..Name")
	f.Add("npm", "@scope/pkg-name")
	f.Add("pypi", "../evil")
	f.Add("npm", "@scope/../escape")
	f.Fuzz(func(t *testing.T, eco, raw string) {
		norm, err := registry.NormalizePackageName(eco, raw)
		if err == nil {
			if norm == "" || len(norm) > 214 {
				t.Fatalf("invalid normalized name %q", norm)
			}
		}
	})
}
