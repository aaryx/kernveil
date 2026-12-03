package sandbox_test

import (
	"testing"

	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestProfileEnvironment_BlocksExtendedInjectionVars(t *testing.T) {
	prof := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "env-hardening",
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/work",
		ReadRoots:          []string{"/srv/work", "/usr"},
		ExecRoots:          []string{"/usr/bin"},
		AllowedExecutables: []string{"/usr/bin/env"},
		EnvAllowlist:       []string{"PATH", "ZDOTDIR", "IFS", "PIP_INDEX_URL", "NPM_CONFIG_REGISTRY", "NODE_EXTRA_CA_CERTS", "PYTHONUSERBASE"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		RequiredControls:   sandbox.MandatoryControls(),
	}
	if err := prof.Validate(); err == nil {
		t.Fatal("expected Validate() to reject dangerous interpreter/shell/pkg-manager variables in env_allowlist")
	}
}
