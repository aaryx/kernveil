package runtimeexec

import (
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/sandbox"
)

func FuzzSpecValidate(f *testing.F) {
	f.Add("UNCONFINED", "/bin/sh", "")
	f.Add("CONFINED", "/bin/sh", "/tmp/audit.jsonl")
	f.Add("BADMODE", "", "")

	f.Fuzz(func(t *testing.T, mode, cmd, auditPath string) {
		var prof *sandbox.Profile
		if strings.EqualFold(strings.TrimSpace(mode), string(ModeConfined)) {
			p := sandbox.Profile{
				SchemaVersion:      sandbox.ProfileSchemaVersion,
				Name:               "fuzz",
				Mode:               sandbox.ModeConfined,
				WorkDir:            "/srv/ws",
				ReadRoots:          []string{"/srv/ws"},
				ExecRoots:          []string{"/bin"},
				AllowedExecutables: []string{"/bin/sh"},
				EnvAllowlist:       []string{"PATH"},
				Network:            sandbox.NetworkDisabled,
				TimeoutSeconds:     30,
				RequiredControls:   sandbox.MandatoryControls(),
			}
			prof = &p
		}
		_ = Spec{
			Mode:      Mode(mode),
			Command:   cmd,
			Profile:   prof,
			AuditPath: auditPath,
		}.Validate()
	})
}
