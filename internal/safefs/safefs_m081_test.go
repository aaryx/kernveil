package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeFS_M081_FaultHooksAndStrictJSON(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "state.json")
	boom := errors.New("injected io hook error")

	for _, tc := range []struct {
		name  string
		hooks FaultHooks
	}{
		{"BeforeSync", FaultHooks{BeforeSync: func() error { return boom }}},
		{"BeforeClose", FaultHooks{BeforeClose: func() error { return boom }}},
		{"BeforeRename", FaultHooks{BeforeRename: func() error { return boom }}},
		{"AfterRename", FaultHooks{AfterRename: func() error { return boom }}},
	} {
		if err := WriteAtomicReplaceWithHooks(target, []byte(`{"ok":true}`), 0o600, ".kv-*", &tc.hooks); !errors.Is(err, boom) {
			t.Errorf("%s: expected %v, got %v", tc.name, boom, err)
		}
	}

	// Verify exclusive create removes only when removeOnError=true or rejects duplicate O_EXCL.
	excl := filepath.Join(tmp, "claim.json")
	if err := WriteExclusiveFile(excl, []byte("claim-1\n"), 0o600, false); err != nil {
		t.Fatal(err)
	}
	if err := WriteExclusiveFile(excl, []byte("claim-2\n"), 0o600, true); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected os.ErrExist on duplicate exclusive create, got %v", err)
	}

	// ReadBoundedFile size cap failure.
	big := filepath.Join(tmp, "big.bin")
	_ = os.WriteFile(big, []byte(strings.Repeat("x", 128)), 0o600)
	if _, err := ReadBoundedFile(big, 64); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}

	// DecodeStrictJSON duplicate keys in arrays/nested objects, unknown fields, and trailing data.
	type doc struct {
		Name string `json:"name"`
	}
	var dst doc
	for _, bad := range []string{
		"",
		`{"name":"a","name":"b"}`,
		`{"name":"a","extra":1}`,
		`{"name":"a"}{"trailing":2}`,
	} {
		if err := DecodeStrictJSON([]byte(bad), 4096, &dst); err == nil {
			t.Errorf("expected DecodeStrictJSON failure on %q", bad)
		}
	}
	if err := RejectDuplicateJSONKeys([]byte(`[{"x":1,"x":2}]`)); err == nil {
		t.Fatal("expected nested array duplicate key rejection")
	}
	if err := RejectDuplicateJSONKeys([]byte(`{"ok":1} {"trailing":2}`)); err == nil {
		t.Fatal("expected trailing data rejection")
	}
}
