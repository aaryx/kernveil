package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAudit_M081_LedgerIDCorruptionAndSanitizeText(t *testing.T) {
	if got := sanitizeText("hello\x00\x7fworld", 5); got != "hello" {
		t.Fatalf("sanitizeText unexpected: %q", got)
	}
	if !containsSecretPattern("Bearer abc") || !containsSecretPattern("ghp_123") || containsSecretPattern("benign") {
		t.Fatal("containsSecretPattern mismatch")
	}

	tmp := t.TempDir()
	jPath := filepath.Join(tmp, "audit.jsonl")
	_ = os.WriteFile(ledgerIDPath(jPath), []byte("   \n"), 0o600)
	if _, err := loadOrInitLedgerID(jPath, ""); err == nil {
		t.Fatal("expected corrupt empty ledger id error")
	}
	_ = os.WriteFile(ledgerIDPath(jPath), []byte("kvl-aaa\n"), 0o600)
	if _, err := loadOrInitLedgerID(jPath, "kvl-bbb"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected ledger_id mismatch error, got %v", err)
	}
	// Block persist when directory isn't writable/blocked by file.
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if _, err := loadOrInitLedgerID(filepath.Join(blocker, "audit.jsonl"), ""); err == nil {
		t.Fatal("expected error reading/writing ledger id under blocker file")
	}
}
