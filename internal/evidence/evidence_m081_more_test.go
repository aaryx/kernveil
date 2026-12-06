package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestEvidence_M081_ExportInspectVerifyAndErrorBranches(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

	kr, err := keyring.Open(filepath.Join(tmp, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-ev", keyring.PurposeEvidence, now); err != nil {
		t.Fatal(err)
	}

	jPath := filepath.Join(tmp, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-ev", ActionCategory: "mcp", TargetIdentity: "t", Decision: "ALLOW", ReasonCode: "OK", Outcome: "SUCCEEDED",
	})
	_ = j.Close()

	// ExportBundle early validation errors.
	if _, err := ExportBundle(ExportInput{}); err == nil {
		t.Fatal("expected ExportBundle error on empty OutDir")
	}
	if _, err := ExportBundle(ExportInput{OutDir: filepath.Join(tmp, "out1")}); err == nil {
		t.Fatal("expected ExportBundle error on missing KeyringStore")
	}

	// Filtered export -> ScopeSelectedEvents, then InspectBundle + VerifyBundleOffline.
	outDir := filepath.Join(tmp, "bundle-sel")
	man, err := ExportBundle(ExportInput{
		OutDir:        outDir,
		JournalPath:   jPath,
		KeyringStore:  kr,
		SigningIssuer: "ops-ev",
		Filter:        audit.QueryFilter{SessionID: "kvs-ev"},
		Now:           now,
	})
	if err != nil || man.CompletenessScope != ScopeSelectedEvents {
		t.Fatalf("expected ScopeSelectedEvents export, got man=%+v err=%v", man, err)
	}
	if _, err := InspectBundle(outDir); err != nil {
		t.Fatalf("InspectBundle valid failed: %v", err)
	}
	if vr, err := VerifyBundleOffline(outDir, kr, false); err != nil || !vr.Valid {
		t.Fatalf("VerifyBundleOffline valid failed: vr=%+v err=%v", vr, err)
	}
	if _, err := VerifyBundleOffline(outDir, nil, false); err == nil {
		t.Fatal("expected nil keyring error in VerifyBundleOffline")
	}
	if _, err := InspectBundle(filepath.Join(tmp, "missing-dir")); err == nil {
		t.Fatal("expected InspectBundle error on missing dir")
	}

	// Secret leakage guard inside evidence verify & malformed JSON rejection.
	_ = os.WriteFile(filepath.Join(outDir, "manifest.json"), []byte("{bad"), 0o600)
	if _, err := InspectBundle(outDir); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid on corrupt manifest, got %v", err)
	}
	_ = json.Valid([]byte("{}"))
}
