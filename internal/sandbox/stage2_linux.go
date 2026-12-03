//go:build linux && amd64

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// init dispatches the stage-2 role before any other package code runs.
//
// This lives in the package (not only in cmd/kernveil) so that the supervisor can re-exec
// whatever binary hosts the runtime — the CLI or the test binary — and still obtain a confining
// stage 2 instead of a normal program entrypoint. The behaviour is identical in both cases: the
// child is spawned with namespaces already created and private control pipes on fds 3-5.
func init() {
	if len(os.Args) > 1 && os.Args[1] == Stage2Subcommand {
		os.Exit(Stage2Main())
	}
}

// Stage2Main is the entrypoint for the confined stage-2 process. It must only be reached through
// the trusted supervisor: it reads its configuration from a private pipe, applies the boundary,
// reports measured evidence, waits for the supervisor's release byte, and only then execs.
//
// A setup failure is reported on the status descriptor and the process exits without ever
// executing the workload.
func Stage2Main() int {
	if err := stage2(); err != nil {
		status := os.NewFile(stage2StatusFD, "status")
		if status != nil {
			_, _ = fmt.Fprintf(status, `{"schema_version":1,"error":%q}`+"\n", err.Error())
			_ = status.Close()
		}
		_, _ = fmt.Fprintf(os.Stderr, "kernveil: confinement setup failed: %v\n", err)
		return 1
	}
	return 0
}

func stage2() error {
	syscall.CloseOnExec(stage2ConfigFD)
	syscall.CloseOnExec(stage2StatusFD)
	syscall.CloseOnExec(stage2AckFD)
	cfgFile := os.NewFile(stage2ConfigFD, "config")
	statusFile := os.NewFile(stage2StatusFD, "status")
	ackFile := os.NewFile(stage2AckFD, "ack")
	if cfgFile == nil || statusFile == nil || ackFile == nil {
		return errors.New("missing stage 2 control descriptors")
	}

	raw, err := io.ReadAll(io.LimitReader(cfgFile, MaxProfileBytes*8))
	if err != nil {
		return fmt.Errorf("read launch spec: %w", err)
	}
	_ = cfgFile.Close()

	var spec launchSpec
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return fmt.Errorf("decode launch spec: %w", err)
	}
	dbg("spec decoded")
	if err := spec.Profile.Validate(); err != nil {
		return err
	}
	dbg("profile validated")
	if got := spec.Profile.Digest(); spec.ProfileDigest != got {
		return fmt.Errorf("launch spec profile digest mismatch (spec=%s computed=%s)", spec.ProfileDigest, got)
	}

	// Observables that live under /proc must be captured before the filesystem boundary is
	// installed: the profile deliberately does not grant /proc. These values cannot change
	// between here and execve (the process keeps its pid, credentials and namespaces), and the
	// supervisor independently re-reads all of them from /proc/<pid> before releasing the
	// workload, so this ordering does not weaken attestation.
	self, err := observeSelf()
	if err != nil {
		return err
	}
	dbg("self observed")
	markInheritedFDsCloseOnExec(stage2AckFD + 1)

	if err := applyRlimits(spec.Profile.Limits); err != nil {
		return err
	}
	dbg("rlimits applied")

	abi, handled, err := EnforceFilesystem(FilesystemRules{
		ReadRoots:  spec.Profile.ReadRoots,
		WriteRoots: spec.Profile.WriteRoots,
		ReadFiles:  spec.Profile.ReadFiles,
		WriteFiles: spec.Profile.WriteFiles,
		ExecRoots:  spec.Profile.ExecRoots,
	})
	if err != nil {
		return err
	}

	dbg("landlock applied")
	denied, err := ApplySeccompDenylistV1()
	if err != nil {
		return err
	}
	dbg("seccomp applied")

	nnp, err := noNewPrivsActive()
	if err != nil {
		return fmt.Errorf("verify no_new_privs: %w", err)
	}
	if !nnp {
		return errors.New("no_new_privs is not active")
	}
	mode, err := SeccompMode()
	if err != nil {
		return fmt.Errorf("verify seccomp mode: %w", err)
	}

	// Prove the boundary is live before the workload may run: these accesses must be denied by
	// the kernel, not by a lexical check.
	deniedProbes := make([]string, 0, len(spec.ReadDenyProbe)+1)
	for _, p := range spec.ReadDenyProbe {
		if err := ProbeDenied(p, false); err != nil {
			return err
		}
		deniedProbes = append(deniedProbes, p)
	}
	if spec.WriteDenyProbe != "" {
		if err := ProbeDenied(spec.WriteDenyProbe, true); err != nil {
			return err
		}
		deniedProbes = append(deniedProbes, spec.WriteDenyProbe+" (write)")
	}

	ev := BoundaryEvidence{
		SchemaVersion: 1,
		SessionID:     spec.SessionID,
		LandlockABI:   abi,
		HandledAccess: handled,
		SeccompMode:   mode,
		SeccompDenied: denied,
		NoNewPrivs:    nnp,
		CapEff:        self.capEff,
		Uid:           os.Geteuid(),
		Gid:           os.Getegid(),
		Namespaces:    self.namespaces,
		DeniedProbes:  deniedProbes,
		Executable:    spec.Executable,
		ProfileDigest: spec.ProfileDigest,
		Distro:        self.distro,
		KernelRelease: self.kernelRelease,
	}
	dbg("probes passed")
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encode evidence: %w", err)
	}
	if _, err := statusFile.Write(payload); err != nil {
		return fmt.Errorf("report evidence: %w", err)
	}
	_ = statusFile.Close()

	ack := make([]byte, 1)
	if _, err := io.ReadFull(ackFile, ack); err != nil {
		return fmt.Errorf("wait for supervisor release: %w", err)
	}
	if ack[0] != 1 {
		return errors.New("supervisor did not authorize dispatch")
	}
	_ = ackFile.Close()

	// Re-verify the authorization binding at the last possible moment: the supervisor resolved
	// and authorized an object, and the path being exec'd must still resolve to that object. A
	// re-pointed symlink fails closed here instead of executing an unauthorized binary.
	resolved, err := filepath.EvalSymlinks(spec.Executable)
	if err != nil {
		return fmt.Errorf("re-resolve executable %q: %w", spec.Executable, err)
	}
	if resolved != spec.ResolvedExecutable {
		return fmt.Errorf("executable %q now resolves to %q, authorized %q", spec.Executable, resolved, spec.ResolvedExecutable)
	}

	argv := append([]string{spec.Executable}, spec.Args...)
	// syscall.Exec never returns on success; all restrictions (Landlock, seccomp, no_new_privs,
	// namespaces, credentials, rlimits) are inherited by the workload.
	if err := syscall.Exec(spec.Executable, argv, spec.Env); err != nil {
		return fmt.Errorf("exec confined workload: %w", err)
	}
	return nil
}

// markInheritedFDsCloseOnExec marks every open file descriptor >= minFD as
// FD_CLOEXEC rather than closing them mid-flight inside the Go runtime (which
// owns the netpoll epoll descriptor on fd >= 6). The kernel closes all flagged
// descriptors atomically at the syscall.Exec boundary before the workload starts.
func markInheritedFDsCloseOnExec(minFD int) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, perr := strconv.Atoi(e.Name())
		if perr != nil || fd < minFD {
			continue
		}
		syscall.CloseOnExec(fd)
	}
}

// selfObservation holds the process facts gathered before the filesystem boundary is applied.
type selfObservation struct {
	capEff        string
	namespaces    map[string]string
	distro        string
	kernelRelease string
}

// observeSelf records the facts that require /proc or /etc access, before Landlock denies them.
func observeSelf() (selfObservation, error) {
	out := selfObservation{namespaces: map[string]string{}}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return out, fmt.Errorf("read own status: %w", err)
	}
	out.capEff = parseStatus(string(status))["CapEff"]
	for _, ns := range []string{"pid", "net", "mnt", "ipc", "uts", "user"} {
		link, lerr := os.Readlink("/proc/self/ns/" + ns)
		if lerr != nil {
			return out, fmt.Errorf("read own %s namespace: %w", ns, lerr)
		}
		out.namespaces[ns] = link
	}
	out.distro = distroName()
	out.kernelRelease = kernelRelease()
	return out, nil
}

// dbg writes a step marker to stderr when KERNVEIL_SANDBOX_DEBUG=1. It is diagnostics only:
// no security decision depends on it.
func dbg(msg string) {
	if os.Getenv("KERNVEIL_SANDBOX_DEBUG") == "1" {
		_, _ = fmt.Fprintf(os.Stderr, "[stage2] %s\n", msg)
	}
}

func distroName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return ""
}

// rlimitNPROC is RLIMIT_NPROC (resource 6). Go's syscall package does not define it on linux/amd64,
// so the stable kernel value is used directly.
const rlimitNPROC = 6

// applyRlimits installs every configured resource limit on the confined process and verifies
// that the kernel accepted the value.
func applyRlimits(l Limits) error {
	type rl struct {
		resource int
		value    uint64
		name     string
	}
	var limits []rl
	if l.MaxAddressSpaceMB > 0 {
		limits = append(limits, rl{syscall.RLIMIT_AS, uint64(l.MaxAddressSpaceMB) << 20, "max_address_space_mb"})
	}
	if l.MaxProcesses > 0 {
		limits = append(limits, rl{rlimitNPROC, uint64(l.MaxProcesses), "max_processes"})
	}
	if l.MaxOpenFiles > 0 {
		limits = append(limits, rl{syscall.RLIMIT_NOFILE, uint64(l.MaxOpenFiles), "max_open_files"})
	}
	if l.MaxFileSizeMB > 0 {
		limits = append(limits, rl{syscall.RLIMIT_FSIZE, uint64(l.MaxFileSizeMB) << 20, "max_file_size_mb"})
	}
	if l.MaxCPUSeconds > 0 {
		limits = append(limits, rl{syscall.RLIMIT_CPU, uint64(l.MaxCPUSeconds), "max_cpu_seconds"})
	}
	// Core dumps are always disabled: a crashing workload must not write host files.
	limits = append(limits, rl{syscall.RLIMIT_CORE, 0, "core"})

	for _, item := range limits {
		lim := syscall.Rlimit{Cur: item.value, Max: item.value}
		if err := syscall.Setrlimit(item.resource, &lim); err != nil {
			return fmt.Errorf("setrlimit %s: %w", item.name, err)
		}
		var got syscall.Rlimit
		if err := syscall.Getrlimit(item.resource, &got); err != nil {
			return fmt.Errorf("getrlimit %s: %w", item.name, err)
		}
		if got.Cur != item.value {
			return fmt.Errorf("rlimit %s verification failed (want %d got %d)", item.name, item.value, got.Cur)
		}
	}
	return nil
}
