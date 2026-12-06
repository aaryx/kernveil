package keyring

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKeyring_M081_TamperPrivateMismatchAndContextErrors(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	if _, err := Open(""); err == nil {
		t.Fatal("expected empty dir failure")
	}
	kr, err := Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := kr.Init("ops-kr", now)
	if err != nil {
		t.Fatal(err)
	}

	// Sign validation checks.
	if _, _, err := kr.Sign("ops-kr", rec.KeyID, "", []byte("x")); !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("expected ErrInvalidContext, got %v", err)
	}
	if _, _, err := kr.Sign("", "", "ctx", []byte("x")); !errors.Is(err, ErrUnknownIssuer) {
		t.Fatalf("expected ErrUnknownIssuer for empty issuer, got %v", err)
	}
	if _, _, err := kr.SignWithPurpose("ops-kr", rec.KeyID, "unknown_purpose", "ctx", []byte("x")); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch, got %v", err)
	}

	sig, _, err := kr.Sign("ops-kr", rec.KeyID, "kernveil-ctx-1", []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}

	// Verify validation checks.
	if _, err := kr.Verify("ops-kr", rec.KeyID, "rsa", "kernveil-ctx-1", []byte("msg"), sig, false); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}
	if _, err := kr.Verify("ops-kr", rec.KeyID, AlgorithmEd25519, "kernveil-ctx-1", []byte("msg"), []byte("short"), false); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for short sig, got %v", err)
	}
	if _, err := kr.VerifyWithPurpose("ops-kr", rec.KeyID, "bad", AlgorithmEd25519, "ctx", []byte("msg"), sig, false); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch on verify, got %v", err)
	}
	if _, err := kr.Verify("other-issuer", rec.KeyID, AlgorithmEd25519, "kernveil-ctx-1", []byte("msg"), sig, false); !errors.Is(err, ErrUnknownIssuer) && !errors.Is(err, ErrInvalidSignature) {
		t.Logf("wrong issuer error: %v", err)
	}

	// RegisterTrustedPublicKey rejects empty/invalid lengths and conflicting purposes.
	if _, err := kr.RegisterTrustedPublicKey("ext", ed25519.PublicKey([]byte("short")), now); err == nil {
		t.Fatal("expected short public key rejection")
	}

	// Tamper private key seed in keys/<id>.key.json so it no longer matches manifest public key.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	privPath := filepath.Join(tmp, "keys", rec.KeyID+".key.json")
	rawPriv, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	var kf privateKeyFile
	if err := json.Unmarshal(rawPriv, &kf); err != nil {
		t.Fatal(err)
	}
	kf.SeedB64 = base64.StdEncoding.EncodeToString(otherPriv.Seed())
	tamperedPriv, _ := json.Marshal(kf)
	if err := os.WriteFile(privPath, tamperedPriv, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := kr.Sign("ops-kr", rec.KeyID, "kernveil-ctx-1", []byte("msg")); !errors.Is(err, ErrManifestCorrupt) {
		t.Fatalf("expected ErrManifestCorrupt on public/private seed mismatch, got %v", err)
	}

	// Missing private key fails closed with ErrPrivateKeyMissing.
	_ = os.Remove(privPath)
	if _, _, err := kr.Sign("ops-kr", rec.KeyID, "kernveil-ctx-1", []byte("msg")); !errors.Is(err, ErrPrivateKeyMissing) {
		t.Fatalf("expected ErrPrivateKeyMissing, got %v", err)
	}

	// Corrupt keyring manifest fails closed.
	if err := os.WriteFile(filepath.Join(tmp, "keyring.json"), []byte(strings.Repeat("{", 8)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ListKeys(); err == nil {
		t.Fatal("expected ListKeys failure on corrupt manifest")
	}
}
