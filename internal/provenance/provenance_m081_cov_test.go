package provenance

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
)

func TestProvenance_M081_ClassificationDigestAndTrustRootEdges(t *testing.T) {
	if got := classifySigstoreVerifyError(nil); got != StatusVerified {
		t.Fatalf("nil error should return StatusVerified, got %s", got)
	}
	cases := []struct {
		msg  string
		want Status
	}{
		{"artifact digest mismatch", StatusSubjectMismatch},
		{"certificate SAN did not match", StatusUntrustedSigner},
		{"oidc issuer mismatch", StatusUntrustedSigner},
		{"rekor tlog verification failed", StatusInvalidSignature},
		{"x509 sct check failed", StatusUntrustedSigner},
		{"signature verification failed", StatusInvalidSignature},
		{"unexpected internal error", StatusUnverified},
	}
	for _, tc := range cases {
		if got := classifySigstoreVerifyError(errors.New(tc.msg)); got != tc.want {
			t.Errorf("classify(%q) = %s, want %s", tc.msg, got, tc.want)
		}
	}

	algo, hexVal := selectStrongestDigest([]artifact.Digest{
		{Algorithm: "sha256", Hex: strings.Repeat("a", 64)},
		{Algorithm: "sha512", Hex: strings.Repeat("b", 128)},
	})
	if algo != "sha512" || len(hexVal) != 128 {
		t.Fatalf("expected sha512 strongest, got %s:%s", algo, hexVal)
	}
	if !matchesAnyPrefixOrExact("https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.8.0-rc.1", []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml"}) {
		t.Fatal("expected workflow prefix@ref match")
	}
	if matchesAnyPrefixOrExact("https://github.com/evil/repo/.github/workflows/release.yml", []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml"}) {
		t.Fatal("evil repo unexpectedly matched")
	}

	// TrustRootStore defensive failures: empty path, corrupt JSON, file instead of dir.
	if _, err := OpenTrustRootStore(""); !errors.Is(err, ErrTrustRootUnavailable) {
		t.Fatalf("expected ErrTrustRootUnavailable, got %v", err)
	}
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "not-a-dir")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if _, err := OpenTrustRootStore(blocker); !errors.Is(err, ErrTrustRootCorrupt) {
		t.Fatalf("expected ErrTrustRootCorrupt, got %v", err)
	}
	corruptStore := filepath.Join(tmp, "corrupt-tr")
	_ = os.MkdirAll(corruptStore, 0o700)
	_ = os.WriteFile(filepath.Join(corruptStore, "trustroots.json"), []byte("{bad-json"), 0o600)
	if _, err := OpenTrustRootStore(corruptStore); err == nil {
		t.Fatal("expected corrupt trustroots.json failure")
	}

	// Uninitialized store refuses UpdateRoot and ActiveRootLookup.
	cleanStore, err := OpenTrustRootStore(filepath.Join(tmp, "empty-tr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cleanStore.ActiveTrustedMaterial(time.Now().UTC(), ""); !errors.Is(err, ErrTrustRootUnavailable) {
		t.Fatal("expected ActiveTrustedMaterial failure on uninitialized store")
	}
	if err := cleanStore.RevokeRoot("r1", RootStatusRevoked, time.Now().UTC()); err == nil {
		t.Fatal("expected RevokeRoot failure on uninitialized store")
	}
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(tmp, "sym-tr")
		if err := os.Symlink(cleanStore.Dir(), linkPath); err == nil {
			if _, err := OpenTrustRootStore(linkPath); !errors.Is(err, ErrTrustRootCorrupt) {
				t.Fatalf("expected symlinked TrustRootStore rejection, got %v", err)
			}
		}
	}
}
