package keyring

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestKeyPurposeSeparation(t *testing.T) {
	kr, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open keyring: %v", err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	capRec, err := kr.InitWithPurpose("cap-issuer", PurposeCapability, now)
	if err != nil {
		t.Fatalf("InitWithPurpose capability: %v", err)
	}
	chkRec, err := kr.InitWithPurpose("chk-issuer", PurposeCheckpoint, now)
	if err != nil {
		t.Fatalf("InitWithPurpose checkpoint: %v", err)
	}
	evRec, err := kr.InitWithPurpose("ev-issuer", PurposeEvidence, now)
	if err != nil {
		t.Fatalf("InitWithPurpose evidence: %v", err)
	}

	payload := []byte(`{"test":"payload"}`)
	chkSig, _, err := kr.SignWithPurpose("chk-issuer", chkRec.KeyID, PurposeCheckpoint, "kernveil-checkpoint-v1", payload)
	if err != nil {
		t.Fatalf("SignWithPurpose checkpoint: %v", err)
	}

	// Checkpoint key must NOT verify as capability/general key or evidence key.
	if _, err := kr.Verify("chk-issuer", chkRec.KeyID, AlgorithmEd25519, "kernveil-checkpoint-v1", payload, chkSig, false); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch using checkpoint key via general Verify, got %v", err)
	}
	if _, err := kr.VerifyWithPurpose("chk-issuer", chkRec.KeyID, PurposeEvidence, AlgorithmEd25519, "kernveil-checkpoint-v1", payload, chkSig, false); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch using checkpoint key for evidence, got %v", err)
	}
	if _, err := kr.VerifyWithPurpose("chk-issuer", chkRec.KeyID, PurposeCheckpoint, AlgorithmEd25519, "kernveil-checkpoint-v1", payload, chkSig, false); err != nil {
		t.Fatalf("VerifyWithPurpose checkpoint failed: %v", err)
	}

	// Capability key must NOT sign checkpoint or evidence payloads.
	if _, _, err := kr.SignWithPurpose("cap-issuer", capRec.KeyID, PurposeCheckpoint, "kernveil-checkpoint-v1", payload); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch signing checkpoint with capability key, got %v", err)
	}
	// Checkpoint/Evidence keys must NOT sign capability/general payloads via Sign().
	if _, _, err := kr.Sign("ev-issuer", evRec.KeyID, "kernveil-cap-v1:mcp", payload); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch signing capability with evidence key, got %v", err)
	}

	// Rotation preserves purpose binding.
	rotRec, _, err := kr.Rotate("chk-issuer", "routine rotation", false, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("Rotate checkpoint key: %v", err)
	}
	if rotRec.Purpose != PurposeCheckpoint {
		t.Fatalf("expected rotated key purpose=%q, got %q", PurposeCheckpoint, rotRec.Purpose)
	}

	// RegisterTrustedPublicKeyWithPurpose rejects re-registering same key under different purpose.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("ext-chk", PurposeCheckpoint, pub, now); err != nil {
		t.Fatalf("RegisterTrustedPublicKeyWithPurpose: %v", err)
	}
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("ext-chk", PurposeEvidence, pub, now); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch when registering existing key with different purpose, got %v", err)
	}
}
