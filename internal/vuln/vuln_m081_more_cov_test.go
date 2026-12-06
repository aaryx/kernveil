package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVuln_M081_OSVMalformedAndTruncatedBodyErrors(t *testing.T) {
	ctx := context.Background()

	// 1. Malformed JSON response -> StatusIncomplete.
	srvBadJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{not-json"))
	}))
	defer srvBadJSON.Close()
	pBad, err := NewOSVProvider(OSVOptions{BaseURL: srvBadJSON.URL, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := pBad.Query(ctx, "npm", "lodash", "4.17.21"); err == nil || res.Status != StatusIncomplete {
		t.Fatalf("expected StatusIncomplete on malformed OSV JSON, got status=%s err=%v", res.Status, err)
	}

	// 2. Truncated response body (Content-Length mismatch -> unexpected EOF during ReadAll) -> StatusUnavailable.
	srvTrunc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "500")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"vulns":[`))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
	}))
	defer srvTrunc.Close()
	pTrunc, err := NewOSVProvider(OSVOptions{BaseURL: srvTrunc.URL, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := pTrunc.Query(ctx, "pypi", "requests", "2.31.0"); err == nil || res.Status != StatusUnavailable {
		t.Fatalf("expected StatusUnavailable on truncated OSV body, got status=%s err=%v", res.Status, err)
	}
}
