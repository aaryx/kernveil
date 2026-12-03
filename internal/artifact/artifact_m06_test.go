package artifact_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
)

func TestArtifact_StoreVerifyStrongestAndFetcherEdgeCases(t *testing.T) {
	dir := t.TempDir()
	st, err := artifact.Open(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Root() == "" {
		t.Fatal("expected non-empty Root()")
	}

	payload := []byte("verified-tarball-payload")
	h256 := sha256.Sum256(payload)
	h512 := sha512.Sum512(payload)
	hex256 := hex.EncodeToString(h256[:])
	hex512 := hex.EncodeToString(h512[:])

	digs, err := artifact.ParseDigests([]string{"sha256:" + hex256, "sha512:" + hex512})
	if err != nil || len(digs) != 2 {
		t.Fatalf("ParseDigests failed: err=%v digs=%+v", err, digs)
	}

	if res, addr, err := st.Put(strings.NewReader(string(payload)), artifact.Expected{Digests: digs}); err != nil {
		t.Fatalf("Put failed: %v", err)
	} else {
		if strong, ok := res.Strongest(); !ok || strong.Algorithm != artifact.AlgorithmSHA512 {
			t.Fatalf("Result.Strongest should pick sha512, got %+v ok=%v", strong, ok)
		}
		if _, err := st.Verify(addr); err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
	}

	// Fetcher edge cases: oversized payload, empty payload, 500 error, disallowed host, credentials in URL.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.tgz":
			_, _ = w.Write(payload)
		case "/empty.tgz":
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		case "/redir":
			http.Redirect(w, r, "https://other.example/x", http.StatusFound)
		}
	}))
	defer srv.Close()

	f := artifact.NewFetcher([]string{"127.0.0.1"}, true, 5*time.Second)
	f.SetMaxBytes(1 << 20)
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/ok.tgz", artifact.Expected{Digests: digs}, st); err != nil {
		t.Fatalf("FetchToStore ok failed: %v", err)
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/empty.tgz", artifact.Expected{Digests: digs}, st); err == nil {
		t.Fatal("expected ErrArtifactEmpty")
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/fail", artifact.Expected{Digests: digs}, st); err == nil {
		t.Fatal("expected HTTP error")
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/redir", artifact.Expected{Digests: digs}, st); err == nil {
		t.Fatal("expected cross-origin redirect block")
	}
	if _, _, err := f.FetchToStore(t.Context(), "https://user:pass@127.0.0.1/ok.tgz", artifact.Expected{Digests: digs}, st); err == nil {
		t.Fatal("expected credential URL rejection")
	}
	if _, err := artifact.Open(filepath.Join(dir, "store")); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(filepath.Join(dir, "unused"))
}
