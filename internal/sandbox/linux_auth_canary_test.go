//go:build linux && amd64

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxConfinedChildCannotReadKeyringOrApprovalCanaries(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)

	authBase := t.TempDir()
	_ = os.Chmod(authBase, 0o755)
	idDir := filepath.Join(authBase, "identity")
	keysDir := filepath.Join(idDir, "keys")
	appDir := filepath.Join(authBase, "approvals")
	for _, d := range []string{idDir, keysDir, appDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o755)
	}
	// Synthetic non-secret canary strings deliberately readable at DAC (0644) so ONLY kernel
	// Landlock + mount namespace isolation blocks child reads!
	keyCanary := filepath.Join(keysDir, "kvk-canary.key.json")
	appCanary := filepath.Join(appDir, "revocations.json")
	if err := os.WriteFile(keyCanary, []byte("CANARY_PRIVATE_SEED"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appCanary, []byte("CANARY_REVOCATION_STATE"), 0o644); err != nil {
		t.Fatal(err)
	}

	hc := ResolveHostContext(f.audit, f.state, nil, nil, nil, nil).
		WithAuthStores(idDir, appDir)

	// HostContext must refuse a manual profile that tries to expose identity or approval stores.
	badProf := f.profile
	badProf.ReadRoots = append(append([]string(nil), f.profile.ReadRoots...), idDir)
	if err := ValidateHostContext(badProf, hc); err == nil {
		t.Fatalf("expected HostContext rejection when profile attempts to read identity dir")
	}

	cp, res, err := StartConfined(context.Background(), Request{
		Profile:     f.profile,
		Executable:  f.shell,
		Args:        []string{"-c", "cat " + keyCanary + " 2>/dev/null || echo BLOCKED_KEY; cat " + appCanary + " 2>/dev/null || echo BLOCKED_APP"},
		AuditPath:   f.audit,
		StateDir:    f.state,
		HostContext: &hc,
	})
	if err != nil {
		t.Fatalf("StartConfined failed: %v (res=%+v)", err, res)
	}
	outBytes := make([]byte, 0, 1024)
	buf := make([]byte, 256)
	for {
		n, rerr := cp.Stdout().Read(buf)
		if n > 0 {
			outBytes = append(outBytes, buf[:n]...)
		}
		if rerr != nil {
			break
		}
	}
	<-cp.WaitDone()
	stdout := string(outBytes)
	stderr := cp.RecentStderr()
	if strings.Contains(stdout, "CANARY_PRIVATE_SEED") || strings.Contains(stdout, "CANARY_REVOCATION_STATE") {
		t.Fatalf("CONFINED child leaked keyring or approval canary contents! stdout=%q stderr=%q", stdout, stderr)
	}
	if !strings.Contains(stdout, "BLOCKED_KEY") || !strings.Contains(stdout, "BLOCKED_APP") {
		t.Fatalf("expected both keyring and approval canary reads to be blocked by kernel isolation, got stdout=%q stderr=%q", stdout, stderr)
	}
}
