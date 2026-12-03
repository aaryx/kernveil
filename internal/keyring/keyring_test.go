package keyring_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/keyring"
)

func TestStore_InitSignVerifyRestartAndNoPrivateKeyLeak(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	st, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("open empty store: %v", err)
	}
	rec, err := st.Init("local-admin", now)
	if err != nil {
		t.Fatalf("init identity: %v", err)
	}
	if rec.Issuer != "local-admin" || rec.Status != keyring.StatusActive || !rec.HasPrivateKey {
		t.Fatalf("unexpected public record: %+v", rec)
	}

	// Verify keyring.json never contains private key seed bytes or seed fields.
	manifestRaw, err := os.ReadFile(filepath.Join(dir, "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(manifestRaw)), "seed_b64") {
		t.Fatalf("manifest unexpectedly contains private seed field: %s", string(manifestRaw))
	}
	privRaw, err := os.ReadFile(filepath.Join(dir, "keys", rec.KeyID+".key.json"))
	if err != nil {
		t.Fatal(err)
	}
	var privMap map[string]any
	if err := json.Unmarshal(privRaw, &privMap); err != nil {
		t.Fatal(err)
	}
	if seedStr, _ := privMap["seed_b64"].(string); seedStr == "" || strings.Contains(string(manifestRaw), seedStr) {
		t.Fatalf("manifest leaks seed or private file missing seed_b64")
	}
	// On non-Windows POSIX hosts, check 0600 key permissions.
	if runtime.GOOS != "windows" {
		info, serr := os.Stat(filepath.Join(dir, "keys", rec.KeyID+".key.json"))
		if serr != nil {
			t.Fatal(serr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 private key perms, got %v", info.Mode().Perm())
		}
	}

	// Refuse silent duplicate active key init.
	if _, err := st.Init("local-admin", now); !errors.Is(err, keyring.ErrActiveKeyExists) {
		t.Fatalf("expected ErrActiveKeyExists, got %v", err)
	}

	// Restart / reopen store and sign/verify with RFC 8032 context separation.
	reopened, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	payload := []byte(`{"action":"test"}`)
	sig, signer, err := reopened.Sign("local-admin", rec.KeyID, "kernveil-cap-v1:mcp_tool_call", payload)
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	if signer.KeyID != rec.KeyID {
		t.Fatalf("signer mismatch: %s vs %s", signer.KeyID, rec.KeyID)
	}
	if _, err := reopened.Verify("local-admin", rec.KeyID, keyring.AlgorithmEd25519, "kernveil-cap-v1:mcp_tool_call", payload, sig, false); err != nil {
		t.Fatalf("verify valid signature failed: %v", err)
	}

	// Cross-context signature reuse must fail.
	if _, err := reopened.Verify("local-admin", rec.KeyID, keyring.AlgorithmEd25519, "kernveil-cap-v1:installer_apply", payload, sig, false); !errors.Is(err, keyring.ErrInvalidSignature) {
		t.Fatalf("expected cross-context failure, got %v", err)
	}
	// Algorithm substitution must fail.
	if _, err := reopened.Verify("local-admin", rec.KeyID, "none", "kernveil-cap-v1:mcp_tool_call", payload, sig, false); !errors.Is(err, keyring.ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}
	// Wrong issuer must fail.
	if _, err := reopened.Verify("other-issuer", rec.KeyID, keyring.AlgorithmEd25519, "kernveil-cap-v1:mcp_tool_call", payload, sig, false); !errors.Is(err, keyring.ErrUnknownIssuer) {
		t.Fatalf("expected ErrUnknownIssuer, got %v", err)
	}
}

func TestStore_RotationRevocationAndCorruptionFailClosed(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	st, _ := keyring.Open(dir)
	k1, err := st.Init("admin", now)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello")
	sig1, _, err := st.Sign("admin", k1.KeyID, "kernveil-test-ctx", payload)
	if err != nil {
		t.Fatal(err)
	}

	// Rotate keeping historical verify allowed when allowRotated=true, but disallowed for new signing.
	k2, prev, err := st.Rotate("admin", "routine rotation", false, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(prev) != 1 || prev[0].Status != keyring.StatusRotated || k2.KeyID == k1.KeyID {
		t.Fatalf("unexpected rotation result: k2=%+v prev=%+v", k2, prev)
	}
	if _, _, err := st.Sign("admin", k1.KeyID, "kernveil-test-ctx", payload); !errors.Is(err, keyring.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive for rotated key signing, got %v", err)
	}
	if _, err := st.Verify("admin", k1.KeyID, keyring.AlgorithmEd25519, "kernveil-test-ctx", payload, sig1, false); !errors.Is(err, keyring.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive when allowRotated=false, got %v", err)
	}
	if _, err := st.Verify("admin", k1.KeyID, keyring.AlgorithmEd25519, "kernveil-test-ctx", payload, sig1, true); err != nil {
		t.Fatalf("expected historical verify with allowRotated=true, got %v", err)
	}

	// Explicit revocation immediately invalidates even when allowRotated=true.
	rev, err := st.Revoke(k1.KeyID, "suspected compromise", now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if rev.Status != keyring.StatusRevoked {
		t.Fatalf("expected REVOKED, got %s", rev.Status)
	}
	if _, err := st.Verify("admin", k1.KeyID, keyring.AlgorithmEd25519, "kernveil-test-ctx", payload, sig1, true); !errors.Is(err, keyring.ErrKeyRevoked) {
		t.Fatalf("expected ErrKeyRevoked, got %v", err)
	}

	// Register external public key without private key: verification works, signing fails cleanly.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := st.RegisterTrustedPublicKey("external-approver", pub, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Sign("external-approver", ext.KeyID, "kernveil-test-ctx", payload); !errors.Is(err, keyring.ErrPrivateKeyMissing) {
		t.Fatalf("expected ErrPrivateKeyMissing, got %v", err)
	}

	// Missing private key on disk fails closed.
	_ = os.Remove(filepath.Join(dir, "keys", k2.KeyID+".key.json"))
	if _, _, err := st.Sign("admin", k2.KeyID, "kernveil-test-ctx", payload); !errors.Is(err, keyring.ErrPrivateKeyMissing) {
		t.Fatalf("expected ErrPrivateKeyMissing after delete, got %v", err)
	}

	// Corrupted keyring manifest fails closed on Open and Verify.
	_ = os.WriteFile(filepath.Join(dir, "keyring.json"), []byte("{corrupt"), 0o600)
	if _, err := keyring.Open(dir); !errors.Is(err, keyring.ErrManifestCorrupt) {
		t.Fatalf("expected ErrManifestCorrupt on open, got %v", err)
	}
	// JSON serialization of PublicKeyRecord never includes private key data.
	b, _ := json.Marshal(k2)
	if strings.Contains(string(b), "seed") {
		t.Fatalf("public record marshaled secret: %s", string(b))
	}
}
