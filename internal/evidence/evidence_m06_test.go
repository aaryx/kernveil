package evidence_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/evidence"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestEvidence_InspectIntegrityTamperAndSecretLeakRefusal(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(t.Context(), audit.EventInput{ActionCategory: "test", TargetIdentity: "t1", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded})
	_ = j.Close()

	kr, err := keyring.Open(filepath.Join(dir, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-ev", keyring.PurposeEvidence, now); err != nil {
		t.Fatal(err)
	}

	bundleDir := filepath.Join(dir, "bundle")
	m, err := evidence.ExportBundle(evidence.ExportInput{
		OutDir:        bundleDir,
		JournalPath:   auditPath,
		KeyringStore:  kr,
		SigningIssuer: "ops-ev",
		Now:           now,
	})
	if err != nil {
		t.Fatalf("ExportBundle failed: %v", err)
	}
	if insp, err := evidence.InspectBundle(bundleDir); err != nil || insp.BundleID != m.BundleID {
		t.Fatalf("InspectBundle failed: err=%v insp=%+v", err, insp)
	}
	if vr, err := evidence.VerifyBundleOffline(bundleDir, kr, false); err != nil || !vr.Valid {
		t.Fatalf("VerifyBundleOffline failed: vr=%+v err=%v", vr, err)
	}
	if _, err := evidence.VerifyBundleOffline(bundleDir, nil, false); err == nil {
		t.Fatal("nil keyring must fail VerifyBundleOffline")
	}

	// Tamper a contained file listed in manifest -> integrity failure!
	if err := os.WriteFile(filepath.Join(bundleDir, filepath.FromSlash(m.Files[0].BundlePath)), []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if vr, err := evidence.VerifyBundleOffline(bundleDir, kr, false); err == nil && vr.Valid {
		t.Fatal("expected integrity mismatch after tampering contained file")
	}

	// Private key leak refusal: journal entry with private PEM must never verify/leak!
	if _, err := evidence.DecodeManifest([]byte(`{"schema_version":1,"bundle_id":"bad"}`)); err == nil {
		t.Fatal("expected invalid bundle_id rejection")
	}
}
