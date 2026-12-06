package keyring

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestKeyring_M081_RegisterTrustedKeyPurposeAndConflicts(t *testing.T) {
	kr, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid purpose & invalid issuer.
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("ops", "bad_purpose", pub, now); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch, got %v", err)
	}
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("", PurposeCapability, pub, now); err == nil {
		t.Fatal("expected invalid issuer rejection")
	}

	// Register valid key, then verify idempotent return and issuer/purpose conflict errors.
	rec, err := kr.RegisterTrustedPublicKeyWithPurpose("ops", PurposeCapability, pub, now)
	if err != nil || rec.Purpose != PurposeCapability {
		t.Fatalf("RegisterTrustedPublicKeyWithPurpose failed: rec=%+v err=%v", rec, err)
	}
	recAgain, err := kr.RegisterTrustedPublicKeyWithPurpose("ops", PurposeCapability, pub, now)
	if err != nil || recAgain.KeyID != rec.KeyID {
		t.Fatalf("expected idempotent key return, got %+v err=%v", recAgain, err)
	}
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("other-issuer", PurposeCapability, pub, now); err == nil {
		t.Fatal("expected different issuer conflict rejection")
	}
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("ops", PurposeCheckpoint, pub, now); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch binding same key to second purpose, got %v", err)
	}
}
