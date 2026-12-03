//go:build linux && amd64

package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
)

// Stage2Subcommand is the hidden argv[1] used to re-exec this binary as the in-namespace
// confinement stage. It is not part of the public CLI surface.
const Stage2Subcommand = "__sandbox_stage2"

// Child file descriptors passed by the supervisor to stage 2.
const (
	stage2ConfigFD = 3
	stage2StatusFD = 4
	stage2AckFD    = 5
)

// confinedUID is the identity the workload always runs as inside the user namespace. It is a
// non-zero uid, so the workload holds no capabilities in its namespace, and the supervisor
// verifies CapEff == 0 before releasing it.
const confinedUID = 65534

// BoundaryEvidence is the stage-2 self-report of the boundary it established. The supervisor
// does not trust it blindly: it cross-checks /proc before releasing the ACK.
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

// launchSpec is the trusted payload handed to stage 2 over a private pipe. It is never passed on
// the command line, because argv is world-readable through /proc/<pid>/cmdline.
type launchSpec struct {
	SessionID     string  `json:"session_id"`
	Profile       Profile `json:"profile"`
	ProfileDigest string  `json:"profile_digest"`
	// Executable is the path the caller asked to run and the path that is exec'd, so argv[0]
	// semantics (multi-call binaries such as busybox) are preserved.
	Executable string `json:"executable"`
	// ResolvedExecutable is the symlink-resolved object that the profile authorized. Stage 2
	// re-resolves Executable and refuses to exec if it no longer matches.
	ResolvedExecutable string   `json:"resolved_executable"`
	Args               []string `json:"args"`
	Env                []string `json:"env"`
	WorkDir            string   `json:"work_dir"`
	ReadDenyProbe      []string `json:"read_deny_probe"`
	WriteDenyProbe     string   `json:"write_deny_probe"`
}

// Request describes one confined execution request.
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
}

// Result is the deterministic outcome of a confined execution.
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
	CgroupActive  bool              `json:"cgroup_active,omitempty"`
	CgroupPath    string            `json:"cgroup_path,omitempty"`
	Leftover      int               `json:"leftover_processes"`
	CleanupOK     bool              `json:"cleanup_complete"`
	Detail        string            `json:"detail,omitempty"`
	KernelRelease string            `json:"kernel_release,omitempty"`
}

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

// ErrCapabilityUnavailable marks a fail-closed refusal to launch in CONFINED mode.
var ErrCapabilityUnavailable = errors.New("mandatory kernel capability unavailable")

func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kvs-" + hex.EncodeToString(b[:]), nil
}

func hashArgs(args []string) string {
	h := sha256.New()
	for _, a := range args {
		h.Write([]byte(strconv.Itoa(len(a))))
		h.Write([]byte{':'})
		h.Write([]byte(a))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Prepare validates a request against structural rules, supervisor host context, and
// live kernel capabilities without executing anything.
func Prepare(req Request) (Profile, error) {
	p := req.Profile
	if err := p.Validate(); err != nil {
		return p, err
	}
	if _, err := queryLandlockABI(); err != nil {
		return p, fmt.Errorf("%w: %v", ErrCapabilityUnavailable, err)
	}
	if !SeccompAvailable() {
		return p, fmt.Errorf("%w: seccomp filter mode unavailable", ErrCapabilityUnavailable)
	}
	var hc HostContext
	if req.HostContext != nil {
		hc = *req.HostContext
		if hc.AuditDir == "" && req.AuditPath != "" {
			hc.AuditDir = normalizeProtectedDir(dirIfFile(req.AuditPath))
		}
		if hc.StateDir == "" && req.StateDir != "" {
			hc.StateDir = normalizeProtectedDir(req.StateDir)
		}
		if len(req.ProtectedDirs) > 0 {
			hc.ProtectedDirs = append(hc.ProtectedDirs, normalizeProtectedList(req.ProtectedDirs)...)
		}
	} else {
		hc = ResolveHostContext(req.AuditPath, req.StateDir, nil, nil, nil, req.ProtectedDirs)
	}
	if err := ValidateHostContext(p, hc); err != nil {
		return p, err
	}
	if len(p.WriteRoots) == 0 && p.TmpDir != "" {
		return p, &ValidationError{Field: "tmp_dir", Message: "a tmp dir requires a writable root"}
	}
	return p, nil
}

// resolveExecutable canonicalizes an executable path, resolving symlinks, so authorization is
// applied to the real object rather than to a link an attacker could re-point.
func resolveExecutable(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", &ValidationError{Field: "executable", Message: "executable is required"}
	}
	if !strings.HasPrefix(p, "/") {
		return "", &ValidationError{Field: "executable", Message: fmt.Sprintf("%q must be an absolute path", p)}
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", &ValidationError{Field: "executable", Message: fmt.Sprintf("cannot resolve %q: %v", p, err)}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", &ValidationError{Field: "executable", Message: fmt.Sprintf("cannot stat %q: %v", resolved, err)}
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", &ValidationError{Field: "executable", Message: fmt.Sprintf("%q is not executable", resolved)}
	}
	return resolved, nil
}

func openAudit(path string) (*audit.Journal, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("CONFINED execution requires a configured audit journal")
	}
	return audit.OpenJournal(path, nil)
}

type launchFailure struct {
	reason string
	detail string
}

type runOutcome struct {
	exitCode int
	signal   string
	pid      int
	started  bool
	confined bool
	leftover int
	timedOut bool
	canceled bool
}

// prepareLaunch validates profile, host context, kernel capabilities, executable binding,
// pre-dispatch audit journal, state directory, and launchSpec for both blocking Launch
// and streaming StartConfined.
func prepareLaunch(ctx context.Context, req Request) (Result, launchSpec, *audit.Journal, bool, bool) {
	res := Result{
		SchemaVersion: 1,
		ProfileName:   req.Profile.Name,
		ProfileDigest: req.Profile.Digest(),
		Executable:    req.Executable,
		State:         StateCreated,
		SupervisorPID: os.Getpid(),
		KernelRelease: kernelRelease(),
	}
	sessionID, err := newSessionID()
	if err != nil {
		res.State = StateFailed
		res.ReasonCode = ReasonConfinementFailed
		res.Detail = "session id generation failed"
		return res, launchSpec{}, nil, false, false
	}
	res.SessionID = sessionID

	profile, err := Prepare(req)
	if err != nil {
		res.State = StateFailed
		res.Detail = err.Error()
		res.ReasonCode = ReasonDeniedProfile
		var ve *ValidationError
		switch {
		case errors.Is(err, ErrCapabilityUnavailable):
			res.ReasonCode = ReasonDeniedPlatform
		case errors.As(err, &ve):
			switch ve.Field {
			case "executable":
				res.ReasonCode = ReasonDeniedExecutable
			case "write_roots", "write_files", "read_roots", "read_files":
				res.ReasonCode = ReasonDeniedProtectedPath
			}
		}
		recordSession(req, res, nil)
		return res, launchSpec{}, nil, false, false
	}
	res.ProfileDigest = profile.Digest()
	res.State = StateValidated

	exe, xerr := resolveExecutable(req.Executable)
	if xerr != nil {
		res.State = StateFailed
		res.ReasonCode = ReasonDeniedExecutable
		res.Detail = xerr.Error()
		recordSession(req, res, nil)
		return res, launchSpec{}, nil, false, false
	}
	if !profile.AuthorizesExecutable(exe) {
		res.State = StateFailed
		res.ReasonCode = ReasonDeniedExecutable
		res.Detail = fmt.Sprintf("%q (resolved %q) is not authorized by allowed_executables", req.Executable, exe)
		recordSession(req, res, nil)
		return res, launchSpec{}, nil, false, false
	}
	res.Executable = req.Executable

	journal := req.AuditJournal
	ownJournal := false
	if journal == nil {
		var jerr error
		journal, jerr = openAudit(req.AuditPath)
		if jerr != nil {
			res.State = StateFailed
			res.ReasonCode = ReasonDeniedAudit
			res.Detail = jerr.Error()
			recordSession(req, res, nil)
			return res, launchSpec{}, nil, false, false
		}
		ownJournal = true
	}

	if _, aerr := journal.Append(ctx, audit.EventInput{
		SessionID:      res.SessionID,
		ActionCategory: "sandbox_execute",
		TargetIdentity: profile.Name + ":" + profile.Digest()[:16],
		Decision:       "ALLOW",
		ReasonCode:     ReasonAuthorized,
		Outcome:        audit.OutcomeSandboxAuthorized,
		Mode:           ModeConfined,
		Metadata: map[string]any{
			"profile":           profile.Name,
			"profile_digest":    profile.Digest(),
			"executable":        exe,
			"args_digest":       hashArgs(req.Args),
			"network":           profile.Network,
			"kernel_release":    res.KernelRelease,
			"required_controls": strings.Join(profile.RequiredControls, ","),
		},
	}); aerr != nil {
		if ownJournal {
			_ = journal.Close()
		}
		res.State = StateFailed
		res.ReasonCode = ReasonDeniedAudit
		res.Detail = "mandatory pre-dispatch audit failed: " + aerr.Error()
		recordSession(req, res, nil)
		return res, launchSpec{}, nil, false, false
	}

	// The protected-state probes assert that the workload is denied these paths. They must exist
	// first, otherwise the probe would fail with ENOENT instead of EACCES and mask a real gap.
	if req.StateDir != "." {
		if err := os.MkdirAll(filepath.Join(req.StateDir, "sessions"), 0o700); err != nil {
			if ownJournal {
				_ = journal.Close()
			}
			res.State = StateFailed
			res.ReasonCode = ReasonConfinementFailed
			res.Detail = "create session state directory: " + err.Error()
			recordSession(req, res, nil)
			return res, launchSpec{}, nil, false, false
		}
	}

	spec := launchSpec{
		SessionID:          res.SessionID,
		Profile:            profile,
		ProfileDigest:      profile.Digest(),
		Executable:         req.Executable,
		ResolvedExecutable: exe,
		Args:               req.Args,
		Env:                profile.Environment(req.HostEnviron),
		WorkDir:            profile.WorkDir,
	}
	if req.AuditPath != "" {
		spec.ReadDenyProbe = append(spec.ReadDenyProbe, req.AuditPath)
	}
	if req.StateDir != "" {
		spec.ReadDenyProbe = append(spec.ReadDenyProbe, filepath.Join(req.StateDir, "sessions"))
	}
	if len(profile.WriteRoots) > 0 && req.AuditPath != "" {
		spec.WriteDenyProbe = filepath.Join(filepath.Dir(req.AuditPath), "sandbox-write-probe")
	}

	res.State = StatePreparing
	if err := EnsureTmpDir(profile.TmpDir); err != nil {
		res.State = StateFailed
		res.ReasonCode = ReasonConfinementFailed
		res.Detail = err.Error()
		appendOutcome(ctx, journal, res, audit.OutcomeSandboxFailed)
		recordSession(req, res, nil)
		if ownJournal {
			_ = journal.Close()
		}
		return res, launchSpec{}, nil, false, false
	}
	return res, spec, journal, ownJournal, true
}

// Launch establishes the kernel boundary and then runs the workload inside it.
//
// Ordering contract: profile validation, host-context validation, executable authorization,
// protected-path checks, durable pre-dispatch audit, clone with namespaces, credential drop,
// stage-2 Landlock + seccomp + rlimits, boundary self-probes, supervisor /proc attestation,
// ACK, exec. The workload never runs before every mandatory step succeeded.
func Launch(ctx context.Context, req Request) Result {
	start := time.Now()
	res, spec, journal, ownJournal, ok := prepareLaunch(ctx, req)
	if !ok {
		return res
	}
	if ownJournal {
		defer func() { _ = journal.Close() }()
	}

	out, failure := runConfined(ctx, spec, journal, &res)
	res.DurationMS = time.Since(start).Milliseconds()
	if failure != nil {
		res.State = StateFailed
		res.ReasonCode = failure.reason
		res.Detail = failure.detail
		appendOutcome(ctx, journal, res, audit.OutcomeSandboxFailed)
		recordSession(req, res, nil)
		return res
	}

	res.ExitCode = out.exitCode
	res.Signal = out.signal
	res.WorkloadPID = out.pid
	res.Started = out.started
	res.Confined = out.confined
	res.Leftover = out.leftover
	res.CleanupOK = out.leftover == 0
	switch {
	case res.Leftover > 0:
		res.State = StateCleanupRequired
		res.ReasonCode = ReasonCleanupIncomplete
	case out.timedOut:
		res.State = StateFailed
		res.ReasonCode = ReasonTimedOut
	case out.canceled:
		res.State = StateFailed
		res.ReasonCode = ReasonCanceled
	default:
		res.State = StateCompleted
		res.ReasonCode = ReasonExited
	}
	appendOutcome(ctx, journal, res, audit.OutcomeSandboxExited)
	recordSession(req, res, res.Evidence)
	return res
}

// StartConfined runs the full validation, pre-dispatch audit, two-phase setup, and supervisor
// /proc attestation handshake, then returns a live streaming ConfinedProcess handle for stdio
// mediation (used by the confined MCP gateway and confined installer runners).
func StartConfined(ctx context.Context, req Request) (*ConfinedProcess, Result, error) {
	res, spec, journal, ownJournal, ok := prepareLaunch(ctx, req)
	if !ok {
		return nil, res, errors.New(res.Detail)
	}
	proc, failure := startConfinedInteractive(ctx, req, spec, journal, ownJournal, &res)
	if failure != nil {
		res.State = StateFailed
		res.ReasonCode = failure.reason
		res.Detail = failure.detail
		appendOutcome(ctx, journal, res, audit.OutcomeSandboxFailed)
		recordSession(req, res, nil)
		if ownJournal {
			_ = journal.Close()
		}
		return nil, res, errors.New(failure.detail)
	}
	return proc, res, nil
}

// kernelRelease returns the running kernel release from uname(2).
func kernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return ""
	}
	b := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		if c < 0 {
			continue
		}
		b = append(b, byte(c)) // #nosec G115 -- guarded c in [1..127]
	}
	return string(b)
}
