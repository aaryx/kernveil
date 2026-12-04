package checkpoint

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckpointNegativeStructureAndLoadAndVerify(t *testing.T) {
	jPath, kr, krec, now := setupJournalWithEvents(t, 2)
	cpPath := filepath.Join(t.TempDir(), "checkpoint.json")

	cp, err := Create(jPath, kr, "audit-authority", krec.KeyID, cpPath, now)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := Verify(cp, nil, false); err == nil {
		t.Fatalf("expected error for nil keyring")
	}

	cases := []struct {
		name   string
		mutate func(*Checkpoint)
	}{
		{"bad_schema", func(c *Checkpoint) { c.SchemaVersion = 99 }},
		{"bad_id", func(c *Checkpoint) { c.CheckpointID = "bad" }},
		{"empty_issuer", func(c *Checkpoint) { c.Issuer = " " }},
		{"bad_algo", func(c *Checkpoint) { c.Algorithm = "rsa" }},
		{"bad_hash", func(c *Checkpoint) { c.HeadHash = "not-hex" }},
		{"seq0_nonzero_hash", func(c *Checkpoint) { c.Sequence = 0; c.RecordCount = 0; c.HeadHash = strings.Repeat("a", 64) }},
		{"count_mismatch", func(c *Checkpoint) { c.RecordCount = 99 }},
		{"bad_ts", func(c *Checkpoint) { c.CreatedAtUTC = "yesterday" }},
		{"empty_sig", func(c *Checkpoint) { c.SignatureB64 = "" }},
	}
	for _, tc := range cases {
		mod := cp
		tc.mutate(&mod)
		if err := Verify(mod, kr, false); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: expected ErrInvalid, got %v", tc.name, err)
		}
	}

	modSig := cp
	modSig.SignatureB64 = "!!!not-base64!!!"
	if err := Verify(modSig, kr, false); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad b64: expected ErrSignature, got %v", err)
	}

	modSig.SignatureB64 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := Verify(modSig, kr, false); !errors.Is(err, ErrSignature) {
		t.Fatalf("forged sig: expected ErrSignature, got %v", err)
	}

	loaded, err := LoadAndVerify(cpPath, kr, false)
	if err != nil || loaded.CheckpointID != cp.CheckpointID {
		t.Fatalf("LoadAndVerify valid: err=%v loaded=%+v", err, loaded)
	}
	_ = os.WriteFile(cpPath, []byte("{bad"), 0o600)
	if _, err := LoadAndVerify(cpPath, kr, false); err == nil {
		t.Fatalf("expected error loading tampered checkpoint")
	}
}
