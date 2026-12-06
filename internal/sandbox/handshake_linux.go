//go:build linux && amd64

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
)

// runConfined performs the two-phase confinement handshake with stage 2:
//
//	clone(namespaces) -> credential drop -> stage-2 setup -> evidence -> supervisor attestation
//	-> single-byte ACK -> exec.
//
// Nothing the workload does can happen before the ACK, and the ACK is only written after the
// supervisor independently confirmed the boundary through /proc.
func runConfined(ctx context.Context, spec launchSpec, journal *audit.Journal, res *Result) (runOutcome, *launchFailure) {
	var out runOutcome
	selfExe, err := os.Executable()
	if err != nil {
		return out, &launchFailure{ReasonConfinementFailed, "resolve supervisor executable: " + err.Error()}
	}
	resolvedSelf, err := filepath.EvalSymlinks(selfExe)
	if err != nil {
		resolvedSelf = selfExe
	}

	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return out, &launchFailure{ReasonConfinementFailed, "create config pipe: " + err.Error()}
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		closeAll(cfgR, cfgW)
		return out, &launchFailure{ReasonConfinementFailed, "create status pipe: " + err.Error()}
	}
	ackR, ackW, err := os.Pipe()
	if err != nil {
		closeAll(cfgR, cfgW, statusR, statusW)
		return out, &launchFailure{ReasonConfinementFailed, "create ack pipe: " + err.Error()}
	}
	defer closeAll(cfgR, statusR, ackR)

	cmd := exec.CommandContext(ctx, resolvedSelf, Stage2Subcommand)
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.Dir = spec.WorkDir
	cmd.Env = spec.Env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	attr := &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Setpgid:                    true,
		Pdeathsig:                  syscall.SIGKILL,
		GidMappingsEnableSetgroups: false,
	}
	if os.Geteuid() == 0 {
		// Root supervisor: map uid 0 so the runtime can perform the credential change inside the
		// namespace, plus the workload uid.
		attr.UidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: 0, Size: 1},
			{ContainerID: confinedUID, HostID: confinedUID, Size: 1},
		}
		attr.GidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: 0, Size: 1},
			{ContainerID: confinedUID, HostID: confinedUID, Size: 1},
		}
	} else {
		// Unprivileged supervisor: the workload uid maps to the caller's real uid, so host file
		// permission checks are unchanged by the namespace.
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: confinedUID, HostID: os.Geteuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: confinedUID, HostID: os.Getegid(), Size: 1}}
	}
	attr.Credential = &syscall.Credential{Uid: confinedUID, Gid: confinedUID}
	cmd.SysProcAttr = attr
	cmd.ExtraFiles = []*os.File{cfgR, statusW, ackR}

	var cg *cgroupLease
	if spec.Profile.Limits.HasCgroupPolicy() {
		var cgErr error
		cg, cgErr = setupSessionCgroup(spec.SessionID, spec.Profile.Limits)
		if cgErr != nil {
			return out, &launchFailure{ReasonDeniedPlatform, "cgroup v2 confinement failed: " + cgErr.Error()}
		}
		res.CgroupActive = true
		res.CgroupPath = cg.dir
	}

	if _, aerr := journal.Append(ctx, audit.EventInput{
		SessionID: res.SessionID, ActionCategory: "sandbox_execute",
		TargetIdentity: spec.Profile.Name, Decision: "ALLOW", ReasonCode: ReasonStarted,
		Outcome: audit.OutcomeSandboxDispatched, Mode: ModeConfined,
		Metadata: map[string]any{"executable": spec.Executable, "network": spec.Profile.Network},
	}); aerr != nil {
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonDeniedAudit, "mandatory dispatch audit failed: " + aerr.Error()}
	}

	if serr := cmd.Start(); serr != nil {
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonConfinementFailed, "start confined stage 2: " + serr.Error()}
	}
	out.pid = cmd.Process.Pid
	// Close the parent copies of the child's descriptors so EOF semantics work.
	closeAll(cfgR, statusW, ackR)

	cfgPayload, merr := json.Marshal(spec)
	if merr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonConfinementFailed, "encode stage 2 config: " + merr.Error()}
	}
	if _, werr := cfgW.Write(cfgPayload); werr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonConfinementFailed, "send stage 2 config: " + werr.Error()}
	}
	_ = cfgW.Close()

	evidence, everr := readEvidence(statusR)
	_ = statusR.Close()
	if everr != nil {
		detail := "stage 2 confinement setup failed: " + everr.Error()
		// Capture the stage-2 exit status so a silent child death is diagnosable rather than
		// reported as an opaque setup failure.
		waitErr := cmd.Wait()
		if cg != nil {
			cg.cleanup()
		}
		code, sig := exitStatus(cmd, waitErr)
		detail += fmt.Sprintf(" (stage2 exit=%d signal=%s", code, sig)
		if waitErr != nil {
			detail += " err=" + waitErr.Error()
		}
		detail += ")"
		return out, &launchFailure{ReasonConfinementFailed, detail}
	}
	ev, derr := decodeEvidence(evidence)
	if derr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonAttestationFailed, "decode boundary evidence: " + derr.Error()}
	}
	res.Evidence = &ev

	if aerr := attestBoundary(cmd.Process.Pid, ev, spec); aerr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonAttestationFailed, aerr.Error()}
	}
	if cg != nil {
		if cgErr := cg.attachPID(cmd.Process.Pid); cgErr != nil {
			abortProcess(cmd)
			cg.cleanup()
			return out, &launchFailure{ReasonDeniedPlatform, "cgroup v2 confinement failed: " + cgErr.Error()}
		}
	}
	out.confined = true
	res.State = StateConfined

	// Release the workload: stage 2 execs only after this single byte.
	if _, werr := ackW.Write([]byte{1}); werr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		return out, &launchFailure{ReasonConfinementFailed, "release workload: " + werr.Error()}
	}
	_ = ackW.Close()
	out.started = true
	res.State = StateRunning

	waitErr := cmd.Wait()
	if cg != nil {
		cg.cleanup()
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			out.timedOut = true
		} else {
			out.canceled = true
		}
	}
	out.exitCode, out.signal = exitStatus(cmd, waitErr)
	res.State = StateTerminating

	// The PID namespace guarantees descendants die with namespace init; verify empirically
	// rather than assuming the kernel behaviour held.
	out.leftover = countNamespaceProcesses(ev.Namespaces["pid"])
	return out, nil
}

func abortProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

func closeAll(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

func exitStatus(cmd *exec.Cmd, waitErr error) (int, string) {
	if cmd.ProcessState != nil {
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return -1, ws.Signal().String()
			}
			return ws.ExitStatus(), ""
		}
		return cmd.ProcessState.ExitCode(), ""
	}
	if waitErr != nil {
		return -1, ""
	}
	return 0, ""
}

func readEvidence(r io.Reader) (string, error) {
	const maxEvidence = 256 * 1024
	buf, err := io.ReadAll(io.LimitReader(r, maxEvidence))
	if err != nil {
		return "", fmt.Errorf("read boundary evidence: %w", err)
	}
	if len(buf) == 0 {
		return "", errors.New("stage 2 exited without reporting a boundary")
	}
	if len(buf) >= maxEvidence {
		return "", errors.New("boundary evidence exceeded bound")
	}
	return string(buf), nil
}

func decodeEvidence(raw string) (BoundaryEvidence, error) {
	// A stage-2 failure payload carries an `error` member instead of boundary evidence. Surface
	// that message rather than reporting only an unknown-field decode error.
	var failure struct {
		SchemaVersion int    `json:"schema_version"`
		Error         string `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &failure); err == nil && failure.Error != "" {
		return BoundaryEvidence{}, fmt.Errorf("stage 2 reported: %s", failure.Error)
	}
	var ev BoundaryEvidence
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return ev, err
	}
	return ev, nil
}

// verifyStatusFields checks the supervisor's own reading of the workload's /proc status. It is a
// separate function so the cross-check can be tested against synthetic values: a workload that
// reported clean evidence but actually retained privileges must still be refused.
func verifyStatusFields(fields map[string]string) error {
	if got := fields["CapEff"]; got != "0000000000000000" {
		return fmt.Errorf("supervisor observed CapEff=%q for workload", got)
	}
	if got := fields["NoNewPrivs"]; got != "1" {
		return fmt.Errorf("supervisor observed NoNewPrivs=%q for workload", got)
	}
	if got := fields["Seccomp"]; got != "2" {
		return fmt.Errorf("supervisor observed Seccomp=%q for workload", got)
	}
	return nil
}

// verifyBoundaryEvidence checks stage 2's signed/structured evidence fields against the expected
// supervisor launchSpec before comparing /proc kernel state.
func verifyBoundaryEvidence(ev BoundaryEvidence, spec launchSpec) error {
	if ev.SessionID == "" || ev.SessionID != spec.SessionID {
		return fmt.Errorf("boundary evidence session id mismatch (got %q want %q)", ev.SessionID, spec.SessionID)
	}
	if ev.ProfileDigest != spec.ProfileDigest {
		return errors.New("boundary evidence profile digest mismatch")
	}
	if ev.Executable != spec.Executable {
		return fmt.Errorf("boundary evidence executable mismatch (got %q want %q)", ev.Executable, spec.Executable)
	}
	if ev.Uid != confinedUID {
		return fmt.Errorf("boundary evidence uid=%d, want %d", ev.Uid, confinedUID)
	}
	if ev.LandlockABI < minLandlockABI {
		return fmt.Errorf("landlock ABI %d below required %d", ev.LandlockABI, minLandlockABI)
	}
	if !ev.NoNewPrivs {
		return errors.New("no_new_privs not active in workload")
	}
	if ev.SeccompMode != seccompModeFilter {
		return fmt.Errorf("seccomp mode %d, want %d", ev.SeccompMode, seccompModeFilter)
	}
	if len(ev.SeccompDenied) == 0 {
		return errors.New("stage 2 reported no seccomp denylist")
	}
	if len(ev.DeniedProbes) == 0 {
		return errors.New("stage 2 reported no denied-access probes")
	}
	if ev.CapEff != "0000000000000000" {
		return fmt.Errorf("workload retains capabilities (CapEff=%s)", ev.CapEff)
	}
	return nil
}

// attestBoundary independently verifies, from the supervisor's side, that the kernel boundary
// exists. Stage-2's self-report alone is never sufficient evidence of confinement.
func attestBoundary(pid int, ev BoundaryEvidence, spec launchSpec) error {
	if err := verifyBoundaryEvidence(ev, spec); err != nil {
		return err
	}

	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return fmt.Errorf("read workload status: %w", err)
	}
	fields := parseStatus(string(status))
	if err := verifyStatusFields(fields); err != nil {
		return err
	}

	// Every security-relevant namespace must differ from the supervisor's.
	for _, ns := range []string{"pid", "net", "mnt", "ipc", "uts", "user"} {
		theirs, nerr := namespaceInode(pid, ns)
		if nerr != nil {
			return fmt.Errorf("read workload %s namespace: %w", ns, nerr)
		}
		ours, oerr := os.Readlink("/proc/self/ns/" + ns)
		if oerr != nil {
			return fmt.Errorf("read supervisor %s namespace: %w", ns, oerr)
		}
		if theirs == ours {
			return fmt.Errorf("workload shares the supervisor's %s namespace (%s)", ns, theirs)
		}
		if ev.Namespaces[ns] != theirs {
			return fmt.Errorf("namespace evidence mismatch for %s", ns)
		}
	}
	return nil
}

func parseStatus(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
	}
	return out
}

func namespaceInode(pid int, ns string) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns))
}

// countNamespaceProcesses counts processes whose pid namespace matches the given inode. It is
// bounded and ignores processes that vanish while scanning.
func countNamespaceProcesses(nsInode string) int {
	if nsInode == "" {
		return 0
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		link, lerr := os.Readlink("/proc/" + name + "/ns/pid")
		if lerr != nil {
			continue
		}
		if link == nsInode {
			count++
		}
	}
	return count
}

func appendOutcome(ctx context.Context, journal *audit.Journal, res Result, outcome string) {
	if journal == nil {
		return
	}
	_, _ = journal.Append(ctx, audit.EventInput{
		SessionID: res.SessionID, ActionCategory: "sandbox_execute",
		TargetIdentity: res.ProfileName, Decision: "ALLOW", ReasonCode: res.ReasonCode,
		Outcome: outcome, Mode: ModeConfined,
		Metadata: map[string]any{
			"exit_code": res.ExitCode, "cleanup_complete": res.CleanupOK,
			"leftover": res.Leftover, "workload_pid": res.WorkloadPID,
		},
	})
}

func recordSession(req Request, res Result, ev *BoundaryEvidence) {
	if req.StateDir == "" {
		return
	}
	start, _ := ProcessStartTicks(os.Getpid())
	rec := SessionRecord{
		SessionID:       res.SessionID,
		State:           res.State,
		ReasonCode:      res.ReasonCode,
		Detail:          res.Detail,
		ProfileName:     res.ProfileName,
		ProfileDigest:   res.ProfileDigest,
		Executable:      res.Executable,
		ArgsDigest:      hashArgs(req.Args),
		NetworkMode:     req.Profile.Network,
		SupervisorPID:   os.Getpid(),
		SupervisorStart: start,
		BootID:          KernelBootID(),
		WorkloadPID:     res.WorkloadPID,
		ExitCode:        res.ExitCode,
		Confined:        res.Confined,
		Started:         res.Started,
		Leftover:        res.Leftover,
		CleanupOK:       res.CleanupOK,
		TmpDir:          req.Profile.TmpDir,
	}
	if ev != nil {
		if raw, err := json.Marshal(ev); err == nil {
			rec.BoundaryEvidence = raw
		}
	}
	_ = WriteSession(req.StateDir, rec)
}

// ConfinedProcess represents an attested, running confined subprocess with controlled stdio pipes.
type ConfinedProcess struct {
	cmd           *exec.Cmd
	stdin         io.WriteCloser
	stdout        io.ReadCloser
	stderrBuf     *tailBuffer
	exited        chan struct{}
	waitErr       error
	shutdownErr   error
	shutdownGrace time.Duration
	closeOnce     sync.Once

	mu     sync.Mutex
	result Result
}

// SessionID returns the attested sandbox session identifier.
func (p *ConfinedProcess) SessionID() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.result.SessionID
}

// Stdin returns the confined process's stdin pipe.
func (p *ConfinedProcess) Stdin() io.WriteCloser { return p.stdin }

// Stdout returns the confined process's stdout pipe.
func (p *ConfinedProcess) Stdout() io.ReadCloser { return p.stdout }

// RecentStderr returns the bounded tail of stderr diagnostics emitted by stage 2 or the workload.
func (p *ConfinedProcess) RecentStderr() string {
	if p == nil || p.stderrBuf == nil {
		return ""
	}
	return p.stderrBuf.String()
}

// WaitDone signals completion with the final exit/cleanup status.
// Every concurrent caller receives an independent buffered channel carrying the terminal waitErr.
func (p *ConfinedProcess) WaitDone() <-chan error {
	ch := make(chan error, 1)
	if p == nil {
		close(ch)
		return ch
	}
	select {
	case <-p.exited:
		ch <- p.waitErr
		close(ch)
	default:
		go func() {
			<-p.exited
			ch <- p.waitErr
			close(ch)
		}()
	}
	return ch
}

// Result waits until the process exits and returns the full recorded session Result.
func (p *ConfinedProcess) Result() Result {
	<-p.exited
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.result
}

// Shutdown closes stdin, waits ShutdownGrace, kills the confined process group if still alive,
// and waits for reaping and session record completion.
func (p *ConfinedProcess) Shutdown() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		if p.stdin != nil {
			_ = p.stdin.Close()
		}
		grace := p.shutdownGrace
		if grace <= 0 {
			grace = 3 * time.Second
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-p.exited:
			p.shutdownErr = p.waitErr
			return
		case <-timer.C:
			if p.cmd != nil && p.cmd.Process != nil {
				_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
				_ = p.cmd.Process.Kill()
			}
			select {
			case <-p.exited:
				p.shutdownErr = p.waitErr
			case <-time.After(2 * time.Second):
				p.shutdownErr = errors.New("timed out waiting for confined process reap after kill")
			}
		}
	})
	return p.shutdownErr
}

func startConfinedInteractive(ctx context.Context, req Request, spec launchSpec, journal *audit.Journal, ownJournal bool, res *Result) (*ConfinedProcess, *launchFailure) {
	selfExe, err := os.Executable()
	if err != nil {
		return nil, &launchFailure{ReasonConfinementFailed, "resolve supervisor executable: " + err.Error()}
	}
	resolvedSelf, err := filepath.EvalSymlinks(selfExe)
	if err != nil {
		resolvedSelf = selfExe
	}

	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return nil, &launchFailure{ReasonConfinementFailed, "create config pipe: " + err.Error()}
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		closeAll(cfgR, cfgW)
		return nil, &launchFailure{ReasonConfinementFailed, "create status pipe: " + err.Error()}
	}
	ackR, ackW, err := os.Pipe()
	if err != nil {
		closeAll(cfgR, cfgW, statusR, statusW)
		return nil, &launchFailure{ReasonConfinementFailed, "create ack pipe: " + err.Error()}
	}
	cleanupHandshakeFDs := func() {
		closeAll(cfgR, cfgW, statusR, statusW, ackR, ackW)
	}

	cmd := exec.Command(resolvedSelf, Stage2Subcommand)
	cmd.Dir = spec.WorkDir
	cmd.Env = spec.Env
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		cleanupHandshakeFDs()
		return nil, &launchFailure{ReasonConfinementFailed, "create workload stdin pipe: " + err.Error()}
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cleanupHandshakeFDs()
		return nil, &launchFailure{ReasonConfinementFailed, "create workload stdout pipe: " + err.Error()}
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		cleanupHandshakeFDs()
		return nil, &launchFailure{ReasonConfinementFailed, "create workload stderr pipe: " + err.Error()}
	}

	attr := &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Setpgid:                    true,
		Pdeathsig:                  syscall.SIGKILL,
		GidMappingsEnableSetgroups: false,
	}
	if os.Geteuid() == 0 {
		attr.UidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: 0, Size: 1},
			{ContainerID: confinedUID, HostID: confinedUID, Size: 1},
		}
		attr.GidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: 0, Size: 1},
			{ContainerID: confinedUID, HostID: confinedUID, Size: 1},
		}
	} else {
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: confinedUID, HostID: os.Geteuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: confinedUID, HostID: os.Getegid(), Size: 1}}
	}
	attr.Credential = &syscall.Credential{Uid: confinedUID, Gid: confinedUID}
	cmd.SysProcAttr = attr
	cmd.ExtraFiles = []*os.File{cfgR, statusW, ackR}

	var cg *cgroupLease
	if spec.Profile.Limits.HasCgroupPolicy() {
		var cgErr error
		cg, cgErr = setupSessionCgroup(spec.SessionID, spec.Profile.Limits)
		if cgErr != nil {
			cleanupHandshakeFDs()
			return nil, &launchFailure{ReasonDeniedPlatform, "cgroup v2 confinement failed: " + cgErr.Error()}
		}
		res.CgroupActive = true
		res.CgroupPath = cg.dir
	}

	if _, aerr := journal.Append(ctx, audit.EventInput{
		SessionID: res.SessionID, ActionCategory: "sandbox_execute",
		TargetIdentity: spec.Profile.Name, Decision: "ALLOW", ReasonCode: ReasonStarted,
		Outcome: audit.OutcomeSandboxDispatched, Mode: ModeConfined,
		Metadata: map[string]any{"executable": spec.Executable, "network": spec.Profile.Network, "streaming": true},
	}); aerr != nil {
		cleanupHandshakeFDs()
		if cg != nil {
			cg.cleanup()
		}
		return nil, &launchFailure{ReasonDeniedAudit, "mandatory dispatch audit failed: " + aerr.Error()}
	}

	if serr := cmd.Start(); serr != nil {
		cleanupHandshakeFDs()
		if cg != nil {
			cg.cleanup()
		}
		return nil, &launchFailure{ReasonConfinementFailed, "start confined stage 2: " + serr.Error()}
	}
	res.WorkloadPID = cmd.Process.Pid
	closeAll(cfgR, statusW, ackR)

	handshakeDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				_ = cmd.Process.Kill()
			}
		case <-handshakeDone:
		}
	}()
	defer close(handshakeDone)

	stderrBuf := &tailBuffer{max: 64 * 1024}
	var stderrWG sync.WaitGroup
	stderrWG.Add(1)
	go func() {
		defer stderrWG.Done()
		_, _ = io.Copy(stderrBuf, stderrPipe)
	}()

	cfgPayload, merr := json.Marshal(spec)
	if merr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		closeAll(cfgW, statusR, ackW)
		stderrWG.Wait()
		return nil, &launchFailure{ReasonConfinementFailed, "encode stage 2 config: " + merr.Error()}
	}
	if _, werr := cfgW.Write(cfgPayload); werr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		closeAll(cfgW, statusR, ackW)
		stderrWG.Wait()
		return nil, &launchFailure{ReasonConfinementFailed, "send stage 2 config: " + werr.Error()}
	}
	_ = cfgW.Close()

	evidence, everr := readEvidence(statusR)
	_ = statusR.Close()
	if everr != nil {
		waitErr := cmd.Wait()
		if cg != nil {
			cg.cleanup()
		}
		stderrWG.Wait()
		code, sig := exitStatus(cmd, waitErr)
		_ = ackW.Close()
		return nil, &launchFailure{ReasonConfinementFailed, fmt.Sprintf("stage 2 confinement setup failed: %s (stage2 exit=%d signal=%s stderr=%s)", everr.Error(), code, sig, strings.TrimSpace(stderrBuf.String()))}
	}
	ev, derr := decodeEvidence(evidence)
	if derr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		_ = ackW.Close()
		stderrWG.Wait()
		return nil, &launchFailure{ReasonAttestationFailed, "decode boundary evidence: " + derr.Error()}
	}
	res.Evidence = &ev

	if aerr := attestBoundary(cmd.Process.Pid, ev, spec); aerr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		_ = ackW.Close()
		stderrWG.Wait()
		return nil, &launchFailure{ReasonAttestationFailed, aerr.Error()}
	}
	if cg != nil {
		if cgErr := cg.attachPID(cmd.Process.Pid); cgErr != nil {
			abortProcess(cmd)
			cg.cleanup()
			_ = ackW.Close()
			stderrWG.Wait()
			return nil, &launchFailure{ReasonDeniedPlatform, "cgroup v2 confinement failed: " + cgErr.Error()}
		}
	}
	res.Confined = true
	res.State = StateConfined

	if _, werr := ackW.Write([]byte{1}); werr != nil {
		abortProcess(cmd)
		if cg != nil {
			cg.cleanup()
		}
		_ = ackW.Close()
		stderrWG.Wait()
		return nil, &launchFailure{ReasonConfinementFailed, "release workload: " + werr.Error()}
	}
	_ = ackW.Close()
	res.Started = true
	res.State = StateRunning

	exited := make(chan struct{})
	proc := &ConfinedProcess{
		cmd:           cmd,
		stdin:         stdinPipe,
		stdout:        stdoutPipe,
		stderrBuf:     stderrBuf,
		exited:        exited,
		shutdownGrace: req.ShutdownGrace,
		result:        *res,
	}

	startTime := time.Now()
	baseRes := *res
	auditCtx := context.WithoutCancel(ctx)
	go func() {
		stderrWG.Wait()
		waitErr := cmd.Wait()
		if cg != nil {
			cg.cleanup()
		}
		exitCode, sig := exitStatus(cmd, waitErr)
		leftover := countNamespaceProcesses(ev.Namespaces["pid"])

		finalRes := baseRes
		finalRes.DurationMS = time.Since(startTime).Milliseconds()
		finalRes.ExitCode = exitCode
		finalRes.Signal = sig
		finalRes.Leftover = leftover
		finalRes.CleanupOK = leftover == 0
		switch {
		case finalRes.Leftover > 0:
			finalRes.State = StateCleanupRequired
			finalRes.ReasonCode = ReasonCleanupIncomplete
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			finalRes.State = StateFailed
			finalRes.ReasonCode = ReasonTimedOut
		case errors.Is(ctx.Err(), context.Canceled):
			finalRes.State = StateFailed
			finalRes.ReasonCode = ReasonCanceled
		default:
			finalRes.State = StateCompleted
			finalRes.ReasonCode = ReasonExited
		}

		proc.mu.Lock()
		proc.result = finalRes
		proc.mu.Unlock()

		appendOutcome(auditCtx, journal, finalRes, audit.OutcomeSandboxExited)
		recordSession(req, finalRes, finalRes.Evidence)
		if ownJournal {
			_ = journal.Close()
		}

		proc.waitErr = waitErr
		close(exited)
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = proc.Shutdown()
		case <-exited:
		}
	}()

	return proc, nil
}

type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-b.max:]...)
		return len(p), nil
	}
	total := len(b.buf) + len(p)
	if total > b.max {
		drop := total - b.max
		copy(b.buf, b.buf[drop:])
		b.buf = b.buf[:len(b.buf)-drop]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(bytes.Clone(b.buf))
}
