package keyring

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestKeyring_Mission08_ValidationRedactionAndNilEdges(t *testing.T) {
	// Ensure privateKeyFile.String() never leaks raw seed bytes.
	pkf := privateKeyFile{KeyID: "kvk-1", SeedB64: "SUPER-SECRET-SEED-VALUE"}
	if s := pkf.String(); strings.Contains(s, "SUPER-SECRET-SEED-VALUE") || !strings.Contains(s, "REDACTED") {
		t.Fatalf("privateKeyFile.String leaked or did not redact: %q", s)
	}

	var nilStore *Store
	if nilStore.Dir() != "" {
		t.Fatal("nil Store Dir() should be empty")
	}
	if _, err := Open(" "); err == nil {
		t.Fatal("expected Open error on whitespace dir")
	}

	kr, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.privateKeyPath("../bad"); err == nil {
		t.Fatal("expected invalid key_id error")
	}
	if ValidPurpose("unknown_purpose") {
		t.Fatal("expected ValidPurpose false for unknown purpose")
	}
	if _, err := kr.InitWithPurpose("iss", "unknown_purpose", time.Now().UTC()); err == nil {
		t.Fatal("expected InitWithPurpose error for invalid purpose")
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := kr.RegisterTrustedPublicKeyWithPurpose("iss", "unknown_purpose", pub, time.Now().UTC()); err == nil {
		t.Fatal("expected RegisterTrustedPublicKeyWithPurpose error for invalid purpose")
	}
	if _, err := kr.VerifyWithPurpose("iss", "kvk-missing", PurposeCapability, AlgorithmEd25519, "ctx", []byte("x"), make([]byte, ed25519.SignatureSize), false); err == nil {
		t.Fatal("expected VerifyWithPurpose error on missing key")
	}
	if _, _, err := kr.SignWithPurpose("iss", "", PurposeCapability, "ctx", []byte("msg")); err == nil {
		t.Fatal("expected SignWithPurpose error with no active key")
	}
	if _, _, err := kr.Rotate("iss", "", false, time.Now().UTC()); err == nil {
		t.Fatal("expected Rotate error when issuer has no key")
	}
}
