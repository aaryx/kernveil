package sandbox_test

import (
	"testing"

	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestProfile_CgroupLimitsValidationAndDigest(t *testing.T) {
	base := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "cg-valid",
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/work",
		ReadRoots:          []string{"/srv/work", "/usr"},
		ExecRoots:          []string{"/usr/bin"},
		AllowedExecutables: []string{"/bin/sh"},
		EnvAllowlist:       []string{"PATH"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		RequiredControls:   sandbox.MandatoryControls(),
	}
	base.ExecRoots = []string{"/bin"}

	withoutCG := base.Digest()
	if base.Limits.HasCgroupPolicy() {
		t.Fatal("zero limits must not report HasCgroupPolicy=true")
	}

	withCG := base
	withCG.Limits.CgroupMemoryMaxMB = 128
	withCG.Limits.CgroupPIDsMax = 8
	withCG.Limits.CgroupCPUQuotaPct = 50
	withCG.Limits.RequireCgroupV2 = true
	if !withCG.Limits.HasCgroupPolicy() {
		t.Fatal("configured cgroup fields must report HasCgroupPolicy=true")
	}
	if err := withCG.Validate(); err != nil {
		t.Fatalf("expected valid cgroup limits, got %v", err)
	}
	if withCG.Digest() == withoutCG {
		t.Fatal("cgroup limits must alter canonical profile digest")
	}

	badParent := withCG
	badParent.Limits.CgroupParentPath = "/tmp/not-cgroup"
	if err := badParent.Validate(); err == nil {
		t.Fatal("expected rejection of cgroup_parent_path outside /sys/fs/cgroup")
	}

	badQuota := withCG
	badQuota.Limits.CgroupCPUQuotaPct = 99999
	if err := badQuota.Validate(); err == nil {
		t.Fatal("expected rejection of out-of-range cgroup_cpu_quota_pct")
	}
}
