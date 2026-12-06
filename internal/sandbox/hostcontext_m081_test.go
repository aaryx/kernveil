package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSandbox_M081_HostContextAndSessionHelpers(t *testing.T) {
	tmp := t.TempDir()
	hc := ResolveHostContext(
		filepath.Join(tmp, "audit", "audit.jsonl"),
		filepath.Join(tmp, "sessions"),
		[]string{filepath.Join(tmp, "pol"), "  "},
		[]string{filepath.Join(tmp, "trust")},
		[]string{filepath.Join(tmp, "art")},
		[]string{filepath.Join(tmp, "prot")},
	).WithAuthStores(filepath.Join(tmp, "id"), filepath.Join(tmp, "app")).
		WithRecoveryStores(filepath.Join(tmp, "snap"), filepath.Join(tmp, "rec")).
		WithTrustRootStore(filepath.Join(tmp, "tr"))

	if hc.TrustRootDir == "" || hc.SnapshotDir == "" || hc.RecoveryDir == "" || hc.IdentityDir == "" || hc.ApprovalDir == "" || len(hc.PolicyDirs) != 1 {
		t.Fatalf("HostContext builder missing normalized fields: %+v", hc)
	}
	if normalizeProtectedDir("   ") != "" {
		t.Fatal("expected empty string on blank dir")
	}
	// StopSession on non-existent/unwritable dir returns error cleanly.
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if _, err := StopSession(blocker, "kvs-missing"); err == nil {
		t.Fatal("expected StopSession error on invalid state dir")
	}
	if _, err := StopSession(tmp, "../bad"); err == nil {
		t.Fatal("expected StopSession error on traversal session id")
	}

	// ValidateHostContext rejects overlaps with protected directories (and works cleanly across host path styles on POSIX).
	prof := Profile{
		SchemaVersion:      1,
		Name:               "overlap-check",
		Mode:               "CONFINED",
		WorkDir:            "/workspace",
		Network:            NetworkDisabled,
		RequiredControls:   MandatoryControls(),
		TimeoutSeconds:     60,
		ReadRoots:          []string{"/workspace", "/protected/tr"},
		ReadFiles:          []string{"/protected/tr/trustroots.json"},
		WriteRoots:         []string{"/workspace/out"},
		ExecRoots:          []string{"/usr/bin"},
		AllowedExecutables: []string{"/usr/bin/echo"},
	}
	if prof.Validate() == nil {
		hcOverlap := HostContext{
			HomeDir:      "/home/user",
			TrustRootDir: "/protected/tr",
		}
		if err := ValidateHostContext(prof, hcOverlap); err == nil {
			t.Fatal("expected ValidateHostContext overlap rejection on ReadRoots/TrustRootDir")
		}
		profFileOnly := prof
		profFileOnly.ReadRoots = []string{"/workspace"}
		if err := ValidateHostContext(profFileOnly, hcOverlap); err == nil {
			t.Fatal("expected ValidateHostContext overlap rejection on ReadFiles/TrustRootDir")
		}
		profHome := profFileOnly
		profHome.ReadFiles = nil
		profHome.WorkDir = "/home/user"
		profHome.ReadRoots = []string{"/home/user"}
		if err := ValidateHostContext(profHome, hcOverlap); err == nil {
			t.Fatal("expected ValidateHostContext rejection on HomeDir")
		}
	}
	// Directly test pathsOverlap symmetry across OS.
	if !pathsOverlap("/a/b", "/a/b/c") || pathsOverlap("/a/b", "/c/d") {
		t.Fatal("pathsOverlap mismatch")
	}
}
