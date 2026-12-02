//go:build !linux || !amd64

package sandbox

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
)

// Stage2Subcommand exists on all platforms so main can dispatch it uniformly.
const Stage2Subcommand = "__sandbox_stage2"

// BoundaryEvidence mirrors the Linux evidence structure for portable decoding.
type BoundaryEvidence struct {
	SchemaVersion int               `json:"schema_version"`
	SessionID     string            `json:"session_id"`
	LandlockABI   int               `json:"landlock_abi"`
	HandledAccess uint64            `json:"handled_access"`
	SeccompMode   int               `json:"seccomp_mode"`
	SeccompDenied []string          `json:"seccomp_denied"`
	NoNewPrivs    bool              `json:"no_new_privs"`
	Uid           int               `json:"uid"`
	Gid           int               `json:"gid"`
	CapEff        string            `json:"cap_eff"`
	Namespaces    map[string]string `json:"namespaces"`
	DeniedProbes  []string          `json:"denied_probes"`
	Executable    string            `json:"executable"`
	ProfileDigest string            `json:"profile_digest"`
	Distro        string            `json:"distro,omitempty"`
	KernelRelease string            `json:"kernel_release,omitempty"`
}

// Request mirrors the Linux request type.
type Request struct {
	Profile       Profile
	Executable    string
	Args          []string
	HostEnviron   []string
	AuditPath     string
	AuditJournal  *audit.Journal
	StateDir      string
	ProtectedDirs []string
	HostContext   *HostContext
	ShutdownGrace time.Duration
	OnLaunch      func(Result)
}

// Result mirrors the Linux result type.
type Result struct {
	SchemaVersion int               `json:"schema_version"`
	SessionID     string            `json:"session_id"`
	State         string            `json:"state"`
	ReasonCode    string            `json:"reason_code"`
	ProfileName   string            `json:"profile_name"`
	ProfileDigest string            `json:"profile_digest"`
	Executable    string            `json:"executable"`
	Started       bool              `json:"started"`
	Confined      bool              `json:"confined"`
	ExitCode      int               `json:"exit_code"`
	Signal        string            `json:"signal,omitempty"`
	DurationMS    int64             `json:"duration_ms"`
	Evidence      *BoundaryEvidence `json:"evidence,omitempty"`
	SupervisorPID int               `json:"supervisor_pid"`
	WorkloadPID   int               `json:"workload_pid,omitempty"`
	Leftover      int               `json:"leftover_processes"`
	CleanupOK     bool              `json:"cleanup_complete"`
	Detail        string            `json:"detail,omitempty"`
	KernelRelease string            `json:"kernel_release,omitempty"`
}

// ErrCapabilityUnavailable marks a fail-closed refusal to launch in CONFINED mode.
var ErrCapabilityUnavailable = fmt.Errorf("mandatory kernel capability unavailable on %s/%s", runtime.GOOS, runtime.GOARCH)

// UnsupportedError is returned when CONFINED mode is requested on a platform without a verified
// kernel enforcement backend. It is never a soft fallback.
type UnsupportedError struct {
	GOOS   string
	GOARCH string
	Detail string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("CONFINED mode is not supported on %s/%s: %s (no silent downgrade to GATEWAY/MONITOR)", e.GOOS, e.GOARCH, e.Detail)
}

// DetectCapabilities reports, honestly, that no verified enforcement backend exists here.
func DetectCapabilities() Capabilities {
	return Capabilities{
		SchemaVersion:     1,
		GOOS:              runtime.GOOS,
		GOARCH:            runtime.GOARCH,
		ConfinedSupported: false,
		Missing:           []string{"linux/amd64 kernel enforcement backend"},
		Probes:            []Probe{{Name: "platform", OK: false, Detail: "CONFINED mode is implemented only for linux/amd64"}},
		Note:              "Windows and macOS have no verified kernel enforcement backend in Mission 03. CONFINED requests fail closed; GATEWAY and MONITOR modes remain available.",
	}
}

// Prepare validates a portable profile (including host-context rules when supplied)
// and refuses to claim enforceability off Linux.
func Prepare(req Request) (Profile, error) {
	if req.HostContext != nil {
		if err := ValidateHostContext(req.Profile, *req.HostContext); err != nil {
			return req.Profile, err
		}
	} else if err := req.Profile.Validate(); err != nil {
		return req.Profile, err
	}
	return req.Profile, &UnsupportedError{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Detail: "no verified kernel enforcement backend"}
}

// Launch refuses to execute anything in CONFINED mode off Linux.
func Launch(_ context.Context, req Request) Result {
	p := req.Profile
	res := Result{
		SchemaVersion: 1,
		State:         StateFailed,
		ReasonCode:    ReasonUnsupportedPlatform,
		ProfileName:   p.Name,
		ProfileDigest: digestsafe(p),
		Executable:    req.Executable,
		SupervisorPID: os.Getpid(),
		Detail:        fmt.Sprintf("CONFINED mode is not supported on %s/%s; no silent downgrade", runtime.GOOS, runtime.GOARCH),
	}
	if req.StateDir != "" {
		_ = WriteSession(req.StateDir, SessionRecord{
			SessionID: "kvs-unsupportedplatform", State: StateFailed, ReasonCode: ReasonUnsupportedPlatform,
			ProfileName: p.Name, ProfileDigest: res.ProfileDigest, Executable: req.Executable,
			SupervisorPID: os.Getpid(), Detail: res.Detail,
		})
	}
	return res
}

// ConfinedProcess is the fail-closed stub of the streaming confined handle off Linux.
type ConfinedProcess struct {
	res Result
}

func (p *ConfinedProcess) SessionID() string     { return p.res.SessionID }
func (p *ConfinedProcess) Stdin() io.WriteCloser { return nil }
func (p *ConfinedProcess) Stdout() io.ReadCloser { return nil }
func (p *ConfinedProcess) RecentStderr() string  { return "" }
func (p *ConfinedProcess) WaitDone() <-chan error {
	ch := make(chan error)
	close(ch)
	return ch
}
func (p *ConfinedProcess) Shutdown() error { return nil }
func (p *ConfinedProcess) Result() Result  { return p.res }

// StartConfined refuses to start any streaming confined process off Linux.
func StartConfined(ctx context.Context, req Request) (*ConfinedProcess, Result, error) {
	res := Launch(ctx, req)
	return nil, res, &UnsupportedError{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Detail: "no verified kernel enforcement backend"}
}

func digestsafe(p Profile) string {
	defer func() { _ = recover() }()
	return p.Digest()
}

// Stage2Main refuses to run off Linux.
func Stage2Main() int {
	_, _ = fmt.Fprintln(os.Stderr, "kernveil: sandbox stage 2 is unsupported on this platform")
	return 1
}

// EnsureTmpDir creates an owner-only temporary directory.
func EnsureTmpDir(p string) error {
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(p, 0o700); err != nil {
		return err
	}
	return nil
}

// KernelBootID is unavailable without /proc.
func KernelBootID() string { return "" }

// ProcessStartTicks cannot be read without /proc.
func ProcessStartTicks(int) (uint64, error) {
	return 0, fmt.Errorf("process start time is unavailable on %s", runtime.GOOS)
}

// ProcessAlive reports whether a process exists.
func ProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(os.Signal(nil)) == nil
}

// TerminateProcess refuses when identity cannot be verified.
func TerminateProcess(pid int, startTicks uint64) error {
	if startTicks == 0 {
		return fmt.Errorf("refusing to signal pid %d: process identity cannot be verified on %s", pid, runtime.GOOS)
	}
	return fmt.Errorf("process termination is unsupported on %s", runtime.GOOS)
}

// SortedDeniedSyscalls reports the documented seccomp denylist names for portable output.
func SortedDeniedSyscalls() []string {
	return []string{"(seccomp filter unavailable on this platform)"}
}
