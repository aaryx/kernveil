package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVuln_M081_FixtureOSVErrorsAndRedirects(t *testing.T) {
	fx := NewFixtureProvider("", map[string]Result{
		"pypi/demo@1.0.0": {Status: StatusNone, Explanation: "clean"},
	})
	if fx.ID() != "fixture" {
		t.Fatalf("unexpected fixture id %q", fx.ID())
	}
	res, err := fx.Query(context.Background(), "pypi", "demo", "1.0.0")
	if err != nil || res.Status != StatusNone {
		t.Fatalf("fixture hit failed: res=%+v err=%v", res, err)
	}
	resMiss, err := fx.Query(context.Background(), "pypi", "other", "2.0.0")
	if err != nil || resMiss.Status != StatusNone {
		t.Fatalf("fixture miss failed: res=%+v err=%v", resMiss, err)
	}
	fx.Err = errors.New("offline")
	if _, err := fx.Query(context.Background(), "pypi", "demo", "1.0.0"); err == nil {
		t.Fatal("expected fixture error propagation")
	}

	if _, err := NewOSVProvider(OSVOptions{BaseURL: "http://api.osv.dev"}); err == nil {
		t.Fatal("expected http refusal without AllowInsecureHTTP")
	}
	if _, err := NewOSVProvider(OSVOptions{BaseURL: "not-a-url"}); err == nil {
		t.Fatal("expected invalid URL error")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/query", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Case") {
		case "redirect":
			http.Redirect(w, r, "https://other.example/x", http.StatusFound)
			return
		case "big":
			_, _ = w.Write([]byte(strings.Repeat("a", 512)))
			return
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "advisory":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vulns": []map[string]any{{
					"id":                "GHSA-test-1",
					"summary":           "bad bug",
					"database_specific": map[string]any{"severity": "CRITICAL"},
				}},
			})
			return
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"vulns": []any{}})
		}
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	osv, err := NewOSVProvider(OSVOptions{
		BaseURL:          srv.URL,
		MaxResponseBytes: 256,
		Timeout:          time.Second,
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := osv.Query(context.Background(), "cargo", "serde", "1.0.0"); err == nil {
		t.Fatal("expected unsupported ecosystem error")
	}
	if _, err := osv.Query(context.Background(), "pypi", "", "1.0.0"); err == nil {
		t.Fatal("expected missing package name error")
	}
	rOK, err := osv.Query(context.Background(), "npm", "left-pad", "1.3.0")
	if err != nil || rOK.Status != StatusNone {
		t.Fatalf("clean OSV query failed: %+v (%v)", rOK, err)
	}

	// Oversize / 500 / advisory responses.
	var hdr string
	rt := osv.client.Transport
	osv.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("X-Case", hdr)
		return rt.RoundTrip(r)
	})
	hdr = "redirect"
	if _, err := osv.Query(context.Background(), "pypi", "demo", "1.0.0"); err == nil {
		t.Fatal("expected cross-origin redirect block")
	}
	hdr = "500"
	if r500, err := osv.Query(context.Background(), "pypi", "demo", "1.0.0"); err == nil || r500.Status != StatusUnavailable {
		t.Fatalf("expected StatusUnavailable on HTTP 500, got %+v (%v)", r500, err)
	}
	hdr = "big"
	if rBig, err := osv.Query(context.Background(), "pypi", "demo", "1.0.0"); err == nil || rBig.Status != StatusIncomplete {
		t.Fatalf("expected StatusIncomplete on oversize body, got %+v (%v)", rBig, err)
	}
	hdr = "advisory"
	if rAdv, err := osv.Query(context.Background(), "pypi", "demo", "1.0.0"); err != nil || rAdv.Status != StatusFound {
		t.Fatalf("expected StatusFound, got %+v (%v)", rAdv, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
