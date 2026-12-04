package installer_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/installer"
)

func TestInstaller_Mission08_OSRunnerAndRunErrors(t *testing.T) {
	ctx := context.Background()
	runner := installer.OSRunner{}
	if _, err := runner.Run(ctx, installer.Spec{}); err == nil {
		t.Fatal("expected error for empty installer command")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	res, err := runner.Run(ctx, installer.Spec{
		Command:     exe,
		Args:        []string{"-test.run=^TestDoesNotMatchAnything$"},
		Dir:         t.TempDir(),
		Timeout:     5 * time.Second,
		HostEnviron: os.Environ(),
	})
	if err != nil {
		t.Fatalf("OSRunner.Run failed: %v", err)
	}
	if res.ExitCode != 0 || res.Confined || res.StartedAt == "" || res.FinishedAt == "" {
		t.Fatalf("unexpected OSRunner result: %+v", res)
	}
}
