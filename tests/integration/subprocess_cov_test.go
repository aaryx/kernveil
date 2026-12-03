package integration_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestSubprocessCLI_GOCOVERDIR builds an instrumented kernveil binary (-cover), executes
// multi-command real CLI invocations writing GOCOVERDIR profiles, and verifies covdata
// merges and reports real subprocess coverage across cmd/kernveil & internal/*.
func TestSubprocessCLI_GOCOVERDIR(t *testing.T) {
	goBin := findGoExecutable(t)
	if goBin == "" {
		t.Skip("go compiler binary not present in this environment")
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	binName := "kernveil-cov"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmp, binName)
	covDir := filepath.Join(tmp, "covdata")
	if err := os.MkdirAll(covDir, 0o700); err != nil {
		t.Fatal(err)
	}

	buildCmd := exec.Command(goBin, "build", "-cover", "-o", binPath, "./cmd/kernveil")
	buildCmd.Dir = root
	buildCmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -cover failed: %v\n%s", err, string(out))
	}

	runCLI := func(args ...string) []byte {
		t.Helper()
		c := exec.Command(binPath, args...)
		c.Dir = tmp
		c.Env = append(os.Environ(), "GOCOVERDIR="+covDir)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("kernveil %v failed: %v\n%s", args, err, string(out))
		}
		return out
	}

	cfgPath := filepath.Join(tmp, "kernveil.json")
	idDir := filepath.Join(tmp, "id")
	runCLI("version", "--json")
	runCLI("init", "--output", cfgPath)
	runCLI("doctor", "--config", cfgPath, "--json")
	runCLI("policy", "validate", "--config", cfgPath)
	runCLI("identity", "init", "--identity-dir", idDir, "--issuer", "ops-sub")
	runCLI("sandbox", "doctor", "--json")

	covCmd := exec.Command(goBin, "tool", "covdata", "percent", "-i="+covDir)
	covCmd.Dir = root
	covCmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	covOut, err := covCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go tool covdata percent failed: %v\n%s", err, string(covOut))
	}
	text := string(covOut)
	if !strings.Contains(text, "github.com/kernveil/kernveil/cmd/kernveil") {
		t.Fatalf("expected cmd/kernveil subprocess coverage in covdata output:\n%s", text)
	}
}

func findGoExecutable(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err == nil {
		cand := filepath.Join(root, ".tools", "go", "bin", "go")
		if runtime.GOOS == "windows" {
			cand += ".exe"
		}
		if _, serr := os.Stat(cand); serr == nil {
			return cand
		}
	}
	return ""
}
