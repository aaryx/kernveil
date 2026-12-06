// Package runtimeexec unifies subprocess execution across KERNVEIL's MCP gateway,
// discovery commands, and installer mediation without duplicating launch, stream,
// cancellation, audit, or cleanup lifecycles.
//
// Two explicit modes exist:
//   - ModeUnconfined: ordinary controlled subprocess launch via internal/execution (no OS confinement).
//   - ModeConfined: kernel-enforced launch via internal/sandbox with mandatory profile,
//     host-context validation, pre-dispatch audit, two-phase /proc attestation, and cleanup.
//
// ModeConfined never downgrades silently to ModeUnconfined.
package runtimeexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/execution"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/snapshot"
)

// Mode identifies the runtime execution boundary.
type Mode string

const (
	ModeUnconfined Mode = "UNCONFINED"
	ModeConfined   Mode = "CONFINED"
)

// Spec configures a single runtime-managed subprocess launch.
type Spec struct {
	Mode          Mode
	Command       string
	Args          []string
	WorkingDir    string
	AllowedEnv    []string
	HostEnviron   []string
	ShutdownGrace time.Duration

	// Required when Mode == ModeConfined:
	Profile       *sandbox.Profile
	AuditPath     string
	AuditJournal  *audit.Journal
	StateDir      string
	IdentityDir   string
	ApprovalDir   string
	ProtectedDirs []string
	HostContext   *sandbox.HostContext

	// Optional Mission 04 cryptographic session and single-use capability enforcement:
	Authorization   *authorization.Service
	SessionID       string
	Principal       string
	PolicyVersion   string
	PolicyDigest    string
	RequireApproval bool
	ApprovalID      string
	CapabilityToken *capabilitytoken.Token

	// Optional Mission 05 pre/post-execution bounded snapshot capture & HostContext store isolation:
	SnapshotStore       *snapshot.Store
	SnapshotRoot        string
	SnapshotDir         string
	RecoveryDir         string
	TrustRootDir        string
	RequirePreSnapshot  bool
	CapturePostSnapshot bool
}

// RunResult captures completion output for buffered one-shot executions.
type RunResult struct {
	ExitCode      int
	Stdout        string
	Stderr        string
	TimedOut      bool
	Canceled      bool
	StartedAt     string
	FinishedAt    string
	Confined      bool
	SandboxResult *sandbox.Result
	PreSnapshot   *snapshot.Manifest
	PostSnapshot  *snapshot.Manifest
	PrePostDiff   *snapshot.DiffReport
}

// Process abstracts a running streaming subprocess across unconfined and confined modes.
type Process struct {
	mode     Mode
	unconf   *execution.ManagedProcess
	confined *sandbox.ConfinedProcess
	authSvc  *authorization.Service
	authDec  *authorization.Decision
	preSnap  *snapshot.Manifest
}

// PreSnapshot returns any pre-execution workspace snapshot captured on Start.
func (p *Process) PreSnapshot() *snapshot.Manifest {
	if p == nil {
		return nil
	}
	return p.preSnap
}

// AuthDecision returns any Mission 04 authorization decision recorded on Start.
func (p *Process) AuthDecision() *authorization.Decision {
	if p == nil {
		return nil
	}
	return p.authDec
}

func (s Spec) effectiveHostContext() *sandbox.HostContext {
	snapDir := s.SnapshotDir
	if snapDir == "" && s.SnapshotStore != nil {
		snapDir = s.SnapshotStore.Dir()
	}
	if s.HostContext == nil {
		if s.IdentityDir == "" && s.ApprovalDir == "" && snapDir == "" && s.RecoveryDir == "" && s.TrustRootDir == "" {
			return nil
		}
		resolved := sandbox.ResolveHostContext(s.AuditPath, s.StateDir, nil, nil, nil, s.ProtectedDirs).
			WithAuthStores(s.IdentityDir, s.ApprovalDir).
			WithRecoveryStores(snapDir, s.RecoveryDir).
			WithTrustRootStore(s.TrustRootDir)
		return &resolved
	}
	if s.IdentityDir == "" && s.ApprovalDir == "" && snapDir == "" && s.RecoveryDir == "" && s.TrustRootDir == "" {
		return s.HostContext
	}
	cp := *s.HostContext
	if s.IdentityDir != "" {
		cp = cp.WithAuthStores(s.IdentityDir, cp.ApprovalDir)
	}
	if s.ApprovalDir != "" {
		cp = cp.WithAuthStores(cp.IdentityDir, s.ApprovalDir)
	}
	if snapDir != "" {
		cp = cp.WithRecoveryStores(snapDir, cp.RecoveryDir)
	}
	if s.RecoveryDir != "" {
		cp = cp.WithRecoveryStores(cp.SnapshotDir, s.RecoveryDir)
	}
	if s.TrustRootDir != "" {
		cp = cp.WithTrustRootStore(s.TrustRootDir)
	}
	return &cp
}

func captureExecutionSnapshot(ctx context.Context, spec Spec, label string) (*snapshot.Manifest, error) {
	if spec.SnapshotStore == nil || strings.TrimSpace(spec.SnapshotRoot) == "" {
		return nil, errors.New("runtimeexec: snapshot store and target root are required")
	}
	var protected []string
	if hc := spec.effectiveHostContext(); hc != nil {
		for _, single := range []string{hc.AuditDir, hc.StateDir, hc.IdentityDir, hc.ApprovalDir, hc.SnapshotDir, hc.RecoveryDir, hc.TrustRootDir} {
			if single != "" {
				protected = append(protected, single)
			}
		}
		protected = append(protected, hc.PolicyDirs...)
		protected = append(protected, hc.TrustDirs...)
		protected = append(protected, hc.ProtectedDirs...)
	}
	m, err := spec.SnapshotStore.Create(snapshot.CreateInput{
		TargetRoot:    spec.SnapshotRoot,
		SessionID:     spec.SessionID,
		Label:         label,
		ProtectedDirs: protected,
		Now:           time.Now().UTC(),
	})
	if err != nil {
		if spec.AuditJournal != nil {
			_, _ = spec.AuditJournal.Append(ctx, audit.EventInput{
				SessionID:      spec.SessionID,
				ActionCategory: "snapshot",
				TargetIdentity: spec.SnapshotRoot,
				PolicyVersion:  spec.PolicyVersion,
				Decision:       "DENY",
				ReasonCode:     "SNAPSHOT_CAPTURE_FAILED",
				Outcome:        audit.OutcomeSnapshotRejected,
				Mode:           string(spec.Mode),
				Metadata:       map[string]any{"label": label, "error": err.Error()},
			})
		}
		return nil, err
	}
	if spec.AuditJournal != nil {
		_, _ = spec.AuditJournal.Append(ctx, audit.EventInput{
			SessionID:      spec.SessionID,
			ActionCategory: "snapshot",
			TargetIdentity: spec.SnapshotRoot,
			PolicyVersion:  spec.PolicyVersion,
			Decision:       "ALLOW",
			ReasonCode:     "SNAPSHOT_CAPTURED",
			Outcome:        audit.OutcomeSnapshotCaptured,
			Mode:           string(spec.Mode),
			SnapshotID:     m.SnapshotID,
			Metadata:       map[string]any{"label": label, "file_count": m.FileCount, "state_digest": m.StateDigest},
		})
	}
	return &m, nil
}

// Validate checks a launch request before any process creation occurs.
func (s Spec) Validate() error {
	if strings.TrimSpace(s.Command) == "" {
		return errors.New("runtimeexec: command is required")
	}
	switch s.Mode {
	case "", ModeUnconfined:
		return nil
	case ModeConfined:
		if s.Profile == nil {
			return errors.New("runtimeexec: CONFINED mode requires a sandbox profile")
		}
		if strings.TrimSpace(s.AuditPath) == "" {
			return errors.New("runtimeexec: CONFINED mode requires an audit journal path")
		}
		_, err := sandbox.Prepare(sandbox.Request{
			Profile:       *s.Profile,
			Executable:    s.Command,
			Args:          s.Args,
			HostEnviron:   s.HostEnviron,
			AuditPath:     s.AuditPath,
			StateDir:      s.StateDir,
			ProtectedDirs: s.ProtectedDirs,
			HostContext:   s.effectiveHostContext(),
			ShutdownGrace: s.ShutdownGrace,
		})
		return err
	default:
		return fmt.Errorf("runtimeexec: unsupported mode %q", s.Mode)
	}
}

// Start launches a subprocess under the requested boundary and returns streaming stdio handles.
// In ModeConfined, the supervisor completes full /proc attestation before Start returns.
func Start(ctx context.Context, spec Spec) (*Process, error) {
	if spec.Mode == "" {
		spec.Mode = ModeUnconfined
	}
	var preSnap *snapshot.Manifest
	if spec.RequirePreSnapshot || (spec.SnapshotStore != nil && strings.TrimSpace(spec.SnapshotRoot) != "") {
		snap, serr := captureExecutionSnapshot(ctx, spec, "pre-exec")
		if serr != nil {
			return nil, fmt.Errorf("SNAPSHOT_REQUIRED_FAILED: %w", serr)
		}
		preSnap = snap
	}
	if spec.Mode == ModeUnconfined {
		mp, err := execution.Start(ctx, execution.Spec{
			Command:       spec.Command,
			Args:          spec.Args,
			WorkingDir:    spec.WorkingDir,
			AllowedEnv:    spec.AllowedEnv,
			HostEnviron:   spec.HostEnviron,
			ShutdownGrace: spec.ShutdownGrace,
		})
		if err != nil {
			return nil, err
		}
		return &Process{mode: ModeUnconfined, unconf: mp, preSnap: preSnap}, nil
	}
	if spec.Mode != ModeConfined {
		return nil, fmt.Errorf("runtimeexec: unsupported mode %q", spec.Mode)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	var authDec *authorization.Decision
	if spec.Authorization != nil {
		profDigest := spec.Profile.Digest()
		polDigest := spec.PolicyDigest
		if polDigest == "" {
			polDigest = "sha256:profile-" + strings.TrimPrefix(profDigest, "sha256:")
		}
		dec, err := spec.Authorization.AuthorizeAction(ctx, authorization.ActionRequest{
			Domain:               identity.DomainConfinedExec,
			Principal:            spec.Principal,
			SessionID:            spec.SessionID,
			Audience:             "kernveil-sandbox",
			ActionCategory:       "confined_exec",
			TargetSummary:        spec.Command,
			SandboxProfileDigest: profDigest,
			PolicyVersion:        spec.PolicyVersion,
			PolicyDigest:         polDigest,
			Mode:                 string(ModeConfined),
			Action: capabilitytoken.ActionSpec{
				Domain:               identity.DomainConfinedExec,
				SessionID:            spec.SessionID,
				PolicyDigest:         polDigest,
				Executable:           spec.Command,
				ExecArgs:             spec.Args,
				WorkingDir:           spec.WorkingDir,
				Env:                  spec.AllowedEnv,
				SandboxProfileDigest: profDigest,
			},
			ConfinementSummary: profDigest,
			RequireApproval:    spec.RequireApproval,
			ApprovalID:         spec.ApprovalID,
			CapabilityToken:    spec.CapabilityToken,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dec.ReasonCode, err)
		}
		if !dec.Authorized {
			return nil, fmt.Errorf("%s: %s (approval_id=%s)", dec.ReasonCode, dec.Explanation, dec.ApprovalID)
		}
		authDec = &dec
	}

	cp, res, err := sandbox.StartConfined(ctx, sandbox.Request{
		Profile:       *spec.Profile,
		Executable:    spec.Command,
		Args:          spec.Args,
		HostEnviron:   spec.HostEnviron,
		AuditPath:     spec.AuditPath,
		AuditJournal:  spec.AuditJournal,
		StateDir:      spec.StateDir,
		ProtectedDirs: spec.ProtectedDirs,
		HostContext:   spec.effectiveHostContext(),
		ShutdownGrace: spec.ShutdownGrace,
	})
	if err != nil {
		if authDec != nil && authDec.Receipt.CapabilityID != "" {
			_ = spec.Authorization.RecordOutcome(authDec.Receipt, approval.StatusOutcomeUnknown, "confined launch failed: "+err.Error())
		}
		if res.ReasonCode != "" {
			return nil, fmt.Errorf("%s: %w", res.ReasonCode, err)
		}
		return nil, err
	}
	return &Process{mode: ModeConfined, confined: cp, authSvc: spec.Authorization, authDec: authDec, preSnap: preSnap}, nil
}

// Run executes a command to completion under the requested boundary while capturing bounded tails.
func Run(ctx context.Context, spec Spec, maxOutputBytes int64) (RunResult, error) {
	started := time.Now().UTC().Format(time.RFC3339Nano)
	res := RunResult{
		StartedAt: started,
		Confined:  spec.Mode == ModeConfined,
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = 64 << 10
	}

	proc, err := Start(ctx, spec)
	if err != nil {
		res.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return res, err
	}
	res.PreSnapshot = proc.PreSnapshot()

	// Non-interactive one-shot commands close stdin immediately so child tools never block waiting for input.
	if proc.Stdin() != nil {
		_ = proc.Stdin().Close()
	}

	outBuf := &tailCap{max: maxOutputBytes}
	var outWG sync.WaitGroup
	if proc.Stdout() != nil {
		outWG.Add(1)
		go func() {
			defer outWG.Done()
			_, _ = io.Copy(outBuf, proc.Stdout())
		}()
	}

	waitErr := <-proc.WaitDone()
	outWG.Wait()
	res.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	res.Stdout = outBuf.String()
	res.Stderr = proc.RecentStderr()

	if spec.CapturePostSnapshot && spec.SnapshotStore != nil && strings.TrimSpace(spec.SnapshotRoot) != "" {
		if postSnap, perr := captureExecutionSnapshot(ctx, spec, "post-exec"); perr == nil {
			res.PostSnapshot = postSnap
			if res.PreSnapshot != nil {
				if diff, derr := spec.SnapshotStore.Diff(res.PreSnapshot.SnapshotID, postSnap.SnapshotID, false); derr == nil {
					res.PrePostDiff = &diff
					if spec.AuditJournal != nil {
						_, _ = spec.AuditJournal.Append(ctx, audit.EventInput{
							SessionID:      spec.SessionID,
							ActionCategory: "snapshot",
							TargetIdentity: spec.SnapshotRoot,
							PolicyVersion:  spec.PolicyVersion,
							Decision:       "ALLOW",
							ReasonCode:     "WORKSPACE_DIFF_OBSERVED",
							Outcome:        audit.OutcomeDiffObserved,
							Mode:           string(spec.Mode),
							SnapshotID:     postSnap.SnapshotID,
							Metadata:       map[string]any{"before_snapshot": res.PreSnapshot.SnapshotID, "changed_count": diff.ChangedCount},
						})
					}
				}
			}
		}
	}

	if proc.Confined() {
		sr := proc.SandboxResult()
		res.SandboxResult = &sr
		res.ExitCode = sr.ExitCode
		res.TimedOut = sr.ReasonCode == sandbox.ReasonTimedOut
		res.Canceled = sr.ReasonCode == sandbox.ReasonCanceled
		if proc.authSvc != nil && proc.authDec != nil && proc.authDec.Receipt.CapabilityID != "" {
			status := approval.StatusCompleted
			detail := fmt.Sprintf("exit=%d", sr.ExitCode)
			if res.TimedOut || res.Canceled || sr.ReasonCode == sandbox.ReasonCleanupIncomplete {
				status = approval.StatusOutcomeUnknown
				detail = sr.ReasonCode
			} else if sr.ExitCode != 0 || waitErr != nil {
				status = approval.StatusFailed
			}
			_ = proc.authSvc.RecordOutcome(proc.authDec.Receipt, status, detail)
		}
		if res.TimedOut {
			return res, context.DeadlineExceeded
		}
		if res.Canceled {
			return res, context.Canceled
		}
		if sr.ReasonCode == sandbox.ReasonCleanupIncomplete {
			return res, fmt.Errorf("sandbox cleanup incomplete (%d leftover processes)", sr.Leftover)
		}
		if sr.ExitCode != 0 {
			return res, nil
		}
		return res, waitErr
	}

	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		return res, ctx.Err()
	}
	if ctx.Err() == context.Canceled {
		res.Canceled = true
		return res, ctx.Err()
	}
	if waitErr != nil {
		type exitCoder interface{ ExitCode() int }
		var ec exitCoder
		if errors.As(waitErr, &ec) {
			res.ExitCode = ec.ExitCode()
			return res, nil
		}
		return res, waitErr
	}
	res.ExitCode = 0
	return res, nil
}

// Stdin returns the process stdin writer.
func (p *Process) Stdin() io.WriteCloser {
	if p == nil {
		return nil
	}
	if p.confined != nil {
		return p.confined.Stdin()
	}
	if p.unconf != nil {
		return p.unconf.Stdin()
	}
	return nil
}

// Stdout returns the process stdout reader.
func (p *Process) Stdout() io.ReadCloser {
	if p == nil {
		return nil
	}
	if p.confined != nil {
		return p.confined.Stdout()
	}
	if p.unconf != nil {
		return p.unconf.Stdout()
	}
	return nil
}

// RecentStderr returns the bounded tail of stderr diagnostics.
func (p *Process) RecentStderr() string {
	if p == nil {
		return ""
	}
	if p.confined != nil {
		return p.confined.RecentStderr()
	}
	if p.unconf != nil {
		return p.unconf.RecentStderr()
	}
	return ""
}

// WaitDone returns the completion signal channel.
func (p *Process) WaitDone() <-chan error {
	if p == nil {
		ch := make(chan error)
		close(ch)
		return ch
	}
	if p.confined != nil {
		return p.confined.WaitDone()
	}
	if p.unconf != nil {
		return p.unconf.WaitDone()
	}
	ch := make(chan error)
	close(ch)
	return ch
}

// Shutdown cleanly terminates the process and reaps its tree.
func (p *Process) Shutdown() error {
	if p == nil {
		return nil
	}
	if p.confined != nil {
		return p.confined.Shutdown()
	}
	if p.unconf != nil {
		return p.unconf.Shutdown()
	}
	return nil
}

// Confined reports whether kernel confinement is active for this process.
func (p *Process) Confined() bool {
	return p != nil && p.mode == ModeConfined && p.confined != nil
}

// SandboxResult returns the recorded sandbox session Result for confined processes.
func (p *Process) SandboxResult() sandbox.Result {
	if p != nil && p.confined != nil {
		return p.confined.Result()
	}
	return sandbox.Result{}
}

type tailCap struct {
	mu  sync.Mutex
	max int64
	buf []byte
}

func (b *tailCap) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if int64(len(p)) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-int(b.max):]...)
		return len(p), nil
	}
	total := int64(len(b.buf)) + int64(len(p))
	if total > b.max {
		drop := total - b.max
		b.buf = append(b.buf, p...)
		b.buf = b.buf[drop:]
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *tailCap) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
