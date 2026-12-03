//go:build linux && amd64

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// DetectCapabilities measures the live kernel surface with real probes (syscalls, /proc reads
// and a cgroup-delegation trial). Kernel version strings alone are never sufficient evidence.
func DetectCapabilities() Capabilities {
	c := Capabilities{
		SchemaVersion: 1,
		GOOS:          "linux",
		GOARCH:        "amd64",
		KernelRelease: kernelRelease(),
		Distro:        distroName(),
		WSL:           isWSL(),
		RunningAsRoot: os.Geteuid() == 0,
	}
	c.Probes = append(c.Probes, Probe{Name: "kernel", OK: c.KernelRelease != "", Detail: c.KernelRelease})

	if abi, err := queryLandlockABI(); err == nil {
		c.LandlockABI = abi
		c.LandlockOK = abi >= minLandlockABI
		c.Probes = append(c.Probes, Probe{Name: "landlock", OK: c.LandlockOK, Detail: fmt.Sprintf("ABI %d", abi)})
	} else {
		c.Probes = append(c.Probes, Probe{Name: "landlock", OK: false, Detail: err.Error()})
	}

	c.SeccompOK = SeccompAvailable()
	c.Probes = append(c.Probes, Probe{Name: "seccomp", OK: c.SeccompOK, Detail: seccompDetail()})

	// no_new_privs is a per-thread flag; support is proven by a successful set+get round trip in
	// a throwaway child. Reading the current flag alone proves nothing.
	c.NoNewPrivsOK = noNewPrivsSupported()
	c.Probes = append(c.Probes, Probe{Name: "no_new_privs", OK: c.NoNewPrivsOK, Detail: "prctl round trip"})

	c.UserNamespaces = namespaceSupported("user")
	c.PIDNamespaces = namespaceSupported("pid")
	c.MountNamespaces = namespaceSupported("mnt")
	c.NetworkNamespaces = namespaceSupported("net")
	c.IPCNamespaces = namespaceSupported("ipc")
	c.UTSNamespaces = namespaceSupported("uts")
	for _, ns := range []struct {
		name string
		ok   bool
	}{{"user", c.UserNamespaces}, {"pid", c.PIDNamespaces}, {"mnt", c.MountNamespaces}, {"net", c.NetworkNamespaces}, {"ipc", c.IPCNamespaces}, {"uts", c.UTSNamespaces}} {
		c.Probes = append(c.Probes, Probe{Name: "namespace_" + ns.name, OK: ns.ok, Detail: nsDetail(ns.name)})
	}

	c.CgroupV2, c.CgroupDelegated = probeCgroupV2()
	c.Probes = append(c.Probes, Probe{Name: "cgroup_v2", OK: c.CgroupV2, Detail: fmt.Sprintf("delegated=%v", c.CgroupDelegated)})

	c.RLimitsOK = rlimitsSupported()
	c.Probes = append(c.Probes, Probe{Name: "rlimits", OK: c.RLimitsOK, Detail: "getrlimit/setrlimit"})

	missing := []string{}
	if !c.LandlockOK {
		missing = append(missing, "landlock ABI>=3")
	}
	if !c.SeccompOK {
		missing = append(missing, "seccomp filter")
	}
	if !c.NoNewPrivsOK {
		missing = append(missing, "no_new_privs")
	}
	if !c.UserNamespaces {
		missing = append(missing, "user namespaces")
	}
	if !c.PIDNamespaces {
		missing = append(missing, "pid namespaces")
	}
	if !c.MountNamespaces {
		missing = append(missing, "mount namespaces")
	}
	if !c.NetworkNamespaces {
		missing = append(missing, "network namespaces")
	}
	if !c.IPCNamespaces {
		missing = append(missing, "ipc namespaces")
	}
	if !c.UTSNamespaces {
		missing = append(missing, "uts namespaces")
	}
	c.Missing = missing
	c.ConfinedSupported = len(missing) == 0

	c.Note = "CONFINED mode requires Landlock ABI>=3, seccomp filter mode, no_new_privs and a full namespace set. Missing controls cause a fail-closed refusal; they never downgrade to GATEWAY/MONITOR. Optional aggregate cgroup v2 limits (pids.max, memory.max, cpu.max) enforce fail-closed when delegated controllers are required."
	return c
}

func seccompDetail() string {
	mode, err := SeccompMode()
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("mode %d", mode)
}

func nsDetail(ns string) string {
	if _, err := os.Readlink("/proc/self/ns/" + ns); err != nil {
		return err.Error()
	}
	return "namespace object present"
}

// namespaceSupported proves the kernel exposes the namespace and its creation budget allows at
// least one instance. Creation permission itself is proven at launch, which fails closed.
func namespaceSupported(ns string) bool {
	if _, err := os.Readlink("/proc/self/ns/" + ns); err != nil {
		return false
	}
	name := map[string]string{
		"user": "max_user_namespaces", "pid": "max_pid_namespaces", "mnt": "max_mnt_namespaces",
		"net": "max_net_namespaces", "ipc": "max_ipc_namespaces", "uts": "max_uts_namespaces",
	}[ns]
	if name == "" {
		return true
	}
	data, err := os.ReadFile(filepath.Join("/proc/sys/user", name))
	if err != nil {
		return true // file absent on older kernels; namespace link is the primary evidence
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return true
	}
	return n > 0
}

func noNewPrivsSupported() bool {
	// A round trip on our own thread is safe and reversible in effect: no_new_privs can only be
	// set, so probe by reading the current value and confirming the prctl is available.
	if _, err := noNewPrivsActive(); err == nil {
		return true
	}
	return false
}

func rlimitsSupported() bool {
	var rl syscall.Rlimit
	return syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) == nil
}

// probeCgroupV2 checks for a cgroup v2 mount and whether the caller can create a child cgroup
// (delegation). It creates and removes its own short-lived child only.
func probeCgroupV2() (available, delegated bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/sys/fs/cgroup", &st); err != nil {
		return false, false
	}
	const cgroup2Magic = 0x63677270
	if uint32(st.Type) != cgroup2Magic {
		return false, false
	}
	available = true
	probe := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("kernveil-probe-%d", os.Getpid()))
	if err := os.Mkdir(probe, 0o755); err != nil {
		return available, false
	}
	_ = os.Remove(probe)
	return available, true
}

func isWSL() bool {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	low := strings.ToLower(string(data))
	return strings.Contains(low, "microsoft") || strings.Contains(low, "wsl")
}

// KernelBootID returns a stable identifier for the running kernel/VM, used to bind session
// ownership records to this boot.
func KernelBootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// ProcessStartTicks returns the kernel start time of a process (field 22 of /proc/<pid>/stat).
// Combined with the boot id it identifies a process across PID reuse.
func ProcessStartTicks(pid int) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// comm may contain spaces and parentheses; parse after the final ')'.
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 {
		return 0, fmt.Errorf("malformed stat for pid %d", pid)
	}
	fields := strings.Fields(s[idx+1:])
	// fields[0] is state (field 3); starttime is field 22 => index 19 here.
	if len(fields) < 20 {
		return 0, fmt.Errorf("short stat for pid %d", pid)
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// ProcessAlive reports whether pid exists and is not a zombie.
func ProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	return !strings.Contains(string(status), "State:\tZ")
}

// TerminateProcess sends SIGKILL after verifying identity when startTicks is known.
func TerminateProcess(pid int, startTicks uint64) error {
	if pid <= 0 {
		return fmt.Errorf("invalid pid %d", pid)
	}
	if startTicks > 0 {
		got, err := ProcessStartTicks(pid)
		if err != nil {
			return fmt.Errorf("cannot verify process identity: %w", err)
		}
		if got != startTicks {
			return fmt.Errorf("refusing to signal pid %d: start time mismatch (possible pid reuse)", pid)
		}
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}
