package evidence

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/checkpoint"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestExportInspectVerifyOfflineBundle(t *testing.T) {
	base := t.TempDir()
	jPath := filepath.Join(base, "audit.jsonl")
	cpPath := filepath.Join(base, "checkpoint.json")
	krDir := filepath.Join(base, "keyring")
	outBundle := filepath.Join(base, "bundle")

	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	kr, err := keyring.Open(krDir)
	if err != nil {
		t.Fatal(err)
	}
	chkKey, err := kr.InitWithPurpose("chk-authority", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatal(err)
	}
	evKey, err := kr.InitWithPurpose("ev-authority", keyring.PurposeEvidence, now)
	if err != nil {
		t.Fatal(err)
	}

	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Append(context.Background(), audit.EventInput{
		SessionID:      "kvs-1122334455667788",
		ActionCategory: "mcp_tool_call",
		TargetIdentity: "fs/read",
		Decision:       "ALLOW",
		ReasonCode:     "OK",
		Outcome:        audit.OutcomeSucceeded,
		Mode:           "enforce",
		Metadata:       map[string]any{"api_key": "secret-val", "safe": "ok"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()

	if _, err := checkpoint.Create(jPath, kr, "chk-authority", chkKey.KeyID, cpPath, now); err != nil {
		t.Fatal(err)
	}

	manifest, err := ExportBundle(ExportInput{
		OutDir:         outBundle,
		JournalPath:    jPath,
		CheckpointPath: cpPath,
		KeyringStore:   kr,
		SigningIssuer:  "ev-authority",
		SigningKeyID:   evKey.KeyID,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	if manifest.CompletenessScope != ScopeCompleteJournal || !manifest.RedactedSecrets {
		t.Fatalf("unexpected bundle manifest: %+v", manifest)
	}

	// Build a clean verifier-side keyring containing ONLY pinned public keys (no private seeds).
	verifierKR, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	chkPub, _ := base64.StdEncoding.DecodeString(chkKey.PublicKeyB64)
	evPub, _ := base64.StdEncoding.DecodeString(evKey.PublicKeyB64)
	if _, err := verifierKR.RegisterTrustedPublicKeyWithPurpose("chk-authority", keyring.PurposeCheckpoint, ed25519.PublicKey(chkPub), now); err != nil {
		t.Fatal(err)
	}
	if _, err := verifierKR.RegisterTrustedPublicKeyWithPurpose("ev-authority", keyring.PurposeEvidence, ed25519.PublicKey(evPub), now); err != nil {
		t.Fatal(err)
	}

	inspected, err := InspectBundle(outBundle)
	if err != nil || inspected.BundleID != manifest.BundleID {
		t.Fatalf("InspectBundle: %v", err)
	}

	vr, err := VerifyBundleOffline(outBundle, verifierKR, false)
	if err != nil || !vr.Valid || !vr.AuditVerified || !vr.CheckpointVerified {
		t.Fatalf("VerifyBundleOffline failed: vr=%+v err=%v", vr, err)
	}

	// Untrusted keyring without pinned public key must fail closed.
	emptyKR, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundleOffline(outBundle, emptyKR, false); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected ErrSignature with unpinned verifier keyring, got %v", err)
	}

	// Selected-event filter explicitly labels bundle SELECTED_EVENTS rather than COMPLETE_JOURNAL.
	filteredDir := filepath.Join(base, "bundle-selected")
	m2, err := ExportBundle(ExportInput{
		OutDir:        filteredDir,
		JournalPath:   jPath,
		KeyringStore:  kr,
		SigningIssuer: "ev-authority",
		SigningKeyID:  evKey.KeyID,
		Filter:        audit.QueryFilter{SessionID: "kvs-1122334455667788"},
		Now:           now,
	})
	if err != nil {
		t.Fatalf("ExportBundle selected: %v", err)
	}
	if m2.CompletenessScope != ScopeSelectedEvents {
		t.Fatalf("expected ScopeSelectedEvents for filtered export, got %q", m2.CompletenessScope)
	}

	// Same-length byte flip on incident_report.json must be caught by SHA-256 verification.
	reportPath := filepath.Join(outBundle, "incident_report.json")
	origReport, rerr := os.ReadFile(reportPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	flipped := append([]byte(nil), origReport...)
	for i := len(flipped) - 1; i >= 0; i-- {
		if flipped[i] >= 'a' && flipped[i] <= 'z' {
			if flipped[i] == 'a' {
				flipped[i] = 'b'
			} else {
				flipped[i] = 'a'
			}
			break
		}
	}
	if err := os.WriteFile(reportPath, flipped, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundleOffline(outBundle, verifierKR, false); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity on same-length tampered bundle file, got %v", err)
	}

	// Size mismatch tampering also invalidates VerifyBundleOffline.
	if err := os.WriteFile(reportPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundleOffline(outBundle, verifierKR, false); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity on modified bundle file, got %v", err)
	}
}

func FuzzDecodeEvidenceManifest(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"bundle_id":"kvev-001122334455"}`))
	f.Add([]byte(strings.Repeat("{}", 100)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeManifest(data)
	})
}
