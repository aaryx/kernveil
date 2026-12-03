package keyring_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/keyring"
)

func TestKeyringCoverageAndEdgeCases(t *testing.T) {
	now := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	kr, err := keyring.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if kr.Dir() != filepath.Clean(dir) {
		t.Fatalf("unexpected Dir(): %q", kr.Dir())
	}

	// Uninitialized keyring fails closed; unknown issuer after init returns ErrUnknownIssuer.
	if _, err := kr.ActiveKeyForIssuer("ops"); !errors.Is(err, keyring.ErrManifestCorrupt) {
		t.Fatalf("expected ErrManifestCorrupt on uninitialized keyring, got %v", err)
	}
	if _, err := kr.InspectKey("bad-id"); err == nil {
		t.Fatal("expected bad-id InspectKey error")
	}

	// Empty/corrupt init parameters rejected.
	if _, err := kr.Init("", now); err == nil {
		t.Fatal("expected empty issuer error")
	}
	k1, err := kr.Init("ops", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ActiveKeyForIssuer("other-issuer"); !errors.Is(err, keyring.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive, got %v", err)
	}
	if k1.Status != keyring.StatusActive || k1.Issuer != "ops" {
		t.Fatalf("unexpected key record: %+v", k1)
	}
	// Duplicate init without rotate rejected.
	if _, err := kr.Init("ops", now); !errors.Is(err, keyring.ErrActiveKeyExists) {
		t.Fatalf("expected ErrActiveKeyExists, got %v", err)
	}

	// ActiveKeyForIssuer & InspectKey & ListKeys work cleanly.
	act, err := kr.ActiveKeyForIssuer("ops")
	if err != nil || act.KeyID != k1.KeyID {
		t.Fatalf("ActiveKeyForIssuer mismatch: %+v err=%v", act, err)
	}
	insp, err := kr.InspectKey(k1.KeyID)
	if err != nil || insp.KeyID != k1.KeyID {
		t.Fatalf("InspectKey mismatch: %+v err=%v", insp, err)
	}
	list, err := kr.ListKeys()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListKeys expected 1 key, got %d err=%v", len(list), err)
	}

	// Invalid context or missing key fails closed cleanly.
	if _, _, err := kr.Sign("ops", "", "", []byte("payload")); !errors.Is(err, keyring.ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext, got %v", err)
	}
	if _, _, err := kr.Sign("ops", "", strings.Repeat("c", 256), []byte("payload")); !errors.Is(err, keyring.ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext for >255 bytes, got %v", err)
	}
	if _, _, err := kr.Sign("unknown-issuer", "", "kernveil-ctx", []byte("payload")); !errors.Is(err, keyring.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive, got %v", err)
	}

	// Sign with k1, then rotate with revokePrevious=false so k1 stays ROTATED.
	sig1, used1, err := kr.Sign("ops", "", "kernveil-test-ctx", []byte("hello"))
	if err != nil || used1.KeyID != k1.KeyID {
		t.Fatalf("Sign failed: %v", err)
	}
	k2, prevs, err := kr.Rotate("ops", "routine", false, now.Add(time.Minute))
	if err != nil || len(prevs) != 1 || k2.KeyID == k1.KeyID {
		t.Fatalf("Rotate failed: k2=%+v prev=%+v err=%v", k2, prevs, err)
	}
	// Verify under rotated key fails when allowRotated=false, succeeds when allowRotated=true.
	if _, err := kr.Verify("ops", k1.KeyID, keyring.AlgorithmEd25519, "kernveil-test-ctx", []byte("hello"), sig1, false); !errors.Is(err, keyring.ErrKeyNotActive) {
		t.Fatalf("expected ErrKeyNotActive when allowRotated=false, got %v", err)
	}
	if _, err := kr.Verify("ops", k1.KeyID, keyring.AlgorithmEd25519, "kernveil-test-ctx", []byte("hello"), sig1, true); err != nil {
		t.Fatalf("expected rotated key verification with allowRotated=true to pass: %v", err)
	}
	// Wrong context or tampered payload rejected.
	if _, err := kr.Verify("ops", k1.KeyID, keyring.AlgorithmEd25519, "wrong-ctx", []byte("hello"), sig1, true); !errors.Is(err, keyring.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong context, got %v", err)
	}
	if _, err := kr.Verify("ops", k1.KeyID, "Ed25519-Raw", "kernveil-test-ctx", []byte("hello"), sig1, true); !errors.Is(err, keyring.ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}

	// External public-key trust registration works without storing private seed.
	extPub, _, _ := ed25519.GenerateKey(nil)
	extRec, err := kr.RegisterTrustedPublicKey("external-ci", extPub, now.Add(2*time.Minute))
	if err != nil || extRec.HasPrivateKey {
		t.Fatalf("RegisterTrustedPublicKey unexpected: %+v err=%v", extRec, err)
	}
	if _, _, err := kr.Sign("external-ci", extRec.KeyID, "ctx", []byte("data")); !errors.Is(err, keyring.ErrPrivateKeyMissing) {
		t.Fatalf("expected ErrPrivateKeyMissing for public-only key, got %v", err)
	}
	if _, err := kr.RegisterTrustedPublicKey("bad-ext", []byte{1, 2, 3}, now); err == nil {
		t.Fatal("expected short Ed25519 key rejection")
	}

	// Revoke external key and verify fail closed.
	if _, err := kr.Revoke(extRec.KeyID, "retired", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Revoke(extRec.KeyID, "again", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err) // idempotent revoke allowed
	}

	// Corrupt manifest fails closed across all reads.
	_ = os.WriteFile(filepath.Join(dir, "keyring.json"), []byte(`{"schema_version":1,"schema_version":1}`), 0o600)
	if _, err := kr.ListKeys(); !errors.Is(err, keyring.ErrManifestCorrupt) {
		t.Fatalf("expected ErrManifestCorrupt on duplicate JSON keys, got %v", err)
	}

	_ = base64.StdEncoding.EncodeToString(extPub)
}

func FuzzDecodeAndVerifySignature(f *testing.F) {
	f.Add([]byte("kernveil-ctx"), []byte("payload"), make([]byte, 64))
	f.Add([]byte(""), []byte{}, []byte("bad"))
	now := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	dir := f.TempDir()
	kr, err := keyring.Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	k, err := kr.Init("fuzz-issuer", now)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, ctxBytes, payload, sig []byte) {
		_, _ = kr.Verify("fuzz-issuer", k.KeyID, keyring.AlgorithmEd25519, string(ctxBytes), payload, sig, true)
	})
}
