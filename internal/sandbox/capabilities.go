package sandbox

import (
	"fmt"
	"runtime"
)

// Probe is one measured capability observation.
type Probe struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Capabilities is the measured kernel/host capability surface for CONFINED mode. Every field is
// produced by an actual probe, never inferred from a version string alone.
type Capabilities struct {
	SchemaVersion int    `json:"schema_version"`
	GOOS          string `json:"goos"`
	GOARCH        string `json:"goarch"`
	KernelRelease string `json:"kernel_release,omitempty"`
	Distro        string `json:"distro,omitempty"`
	WSL           bool   `json:"wsl"`
	RunningAsRoot bool   `json:"running_as_root"`

	LandlockABI       int  `json:"landlock_abi"`
	LandlockOK        bool `json:"landlock_fs"`
	SeccompOK         bool `json:"seccomp_filter"`
	NoNewPrivsOK      bool `json:"no_new_privs"`
	UserNamespaces    bool `json:"user_namespace"`
	PIDNamespaces     bool `json:"pid_namespace"`
	MountNamespaces   bool `json:"mount_namespace"`
	NetworkNamespaces bool `json:"network_namespace"`
	IPCNamespaces     bool `json:"ipc_namespace"`
	UTSNamespaces     bool `json:"uts_namespace"`
	CgroupV2          bool `json:"cgroup_v2"`
	CgroupDelegated   bool `json:"cgroup_delegated"`
	RLimitsOK         bool `json:"rlimits"`

	ConfinedSupported bool     `json:"confined_supported"`
	Missing           []string `json:"missing,omitempty"`
	Probes            []Probe  `json:"probes"`
	Note              string   `json:"note"`
}

// Supported reports whether CONFINED mode can be offered on this host.
func (c Capabilities) Supported() bool { return c.ConfinedSupported }

// RequireSupported returns an *UnsupportedError unless CONFINED mode is available.
func (c Capabilities) RequireSupported() error {
	if c.ConfinedSupported {
		return nil
	}
	detail := "missing: " + joinOrNone(c.Missing)
	if len(c.Missing) == 0 {
		detail = "no verified Linux kernel enforcement backend"
	}
	return &UnsupportedError{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Detail: detail}
}

// CheckSupported is a lightweight guard used by CLI paths that must not advertise CONFINED
// support where no backend exists.
func CheckSupported() error {
	return DetectCapabilities().RequireSupported()
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	out := ""
	for i, s := range items {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

// Describe renders a one-line summary for CLI output.
func (c Capabilities) Describe() string {
	status := "UNSUPPORTED"
	if c.ConfinedSupported {
		status = "SUPPORTED"
	}
	return fmt.Sprintf("CONFINED mode %s on %s/%s (landlock ABI %d)", status, c.GOOS, c.GOARCH, c.LandlockABI)
}
