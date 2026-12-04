package installplan_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/installplan"
)

func TestInstallPlan_Mission08_LoadWriteAndExpiryEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if _, err := installplan.LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected LoadFile error on missing path")
	}
	if _, err := installplan.LoadFile(dir); err == nil {
		t.Fatal("expected LoadFile error on directory path")
	}
	emptyFile := filepath.Join(dir, "empty.json")
	_ = os.WriteFile(emptyFile, nil, 0o600)
	if _, err := installplan.LoadFile(emptyFile); err == nil {
		t.Fatal("expected LoadFile error on empty file")
	}
	if _, err := installplan.Decode(nil); err == nil {
		t.Fatal("expected Decode error on empty bytes")
	}
	blockingFile := filepath.Join(dir, "not-a-dir")
	_ = os.WriteFile(blockingFile, []byte("x"), 0o600)
	if err := installplan.WriteFile(filepath.Join(blockingFile, "plan.json"), installplan.Plan{}); err == nil {
		t.Fatal("expected WriteFile error when parent path is a regular file")
	}

	if _, err := (installplan.Plan{ExpiresAtUTC: "not-rfc3339"}).Expiry(); err == nil {
		t.Fatal("expected Expiry error on bad timestamp")
	}
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	exp, err := (installplan.Plan{ExpiresAtUTC: now.Format(time.RFC3339Nano)}).Expiry()
	if err != nil || !exp.Equal(now) {
		t.Fatalf("expected valid Expiry=%v, got %v err=%v", now, exp, err)
	}
}
