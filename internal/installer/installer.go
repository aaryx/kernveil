// Package installer implements narrowly scoped, audited installer mediation.
//
// Enforcement boundary: KERNVEIL mediates only the exact operations it builds
// itself, from a validated immutable plan, using a configured package-manager
// executable and structured arguments (never a shell). It does not intercept
// terminals, other package managers, or arbitrary processes; universal execution
// confinement is Mission 03. The mediated process still runs with the invoking
// user's authority.
package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/installplan"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/runtimeexec"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/supplypolicy"
)

// Mediation reason codes.
const (
	CodeAuthorized         = "INSTALL_AUTHORIZED"
	CodeDeniedPlan         = "INSTALL_DENIED_PLAN"
	CodeDeniedConfirmation = "INSTALL_DENIED_CONFIRMATION"
	CodeDeniedPolicy       = "INSTALL_DENIED_POLICY"
	CodeDeniedAudit        = "INSTALL_DENIED_AUDIT"
	CodeDeniedArtifact     = "INSTALL_DENIED_ARTIFACT"
	CodeDeniedInput        = "INSTALL_DENIED_INPUT"
	CodeInputChanged       = "INSTALL_DENIED_INPUT_CHANGED"
	CodeDeniedInstaller    = "INSTALL_DENIED_INSTALLER"
	CodeDeniedConfinement  = "INSTALL_DENIED_CONFINEMENT"
	CodeSucceeded          = "INSTALL_SUCCEEDED"
	CodeFailed             = "INSTALL_FAILED"
	CodeCanceled           = "INSTALL_CANCELED"
	CodeTimedOut           = "INSTALL_TIMEOUT"
	CodeUnknown            = "INSTALL_UNKNOWN"
	CodePostVerifyFailed   = "INSTALL_POST_VERIFY_FAILED"
)

// Spec is a fully formed, non-shell installer invocation.
type Spec struct {
	Command        string
	Args           []string
	Dir            string
	AllowedEnv     []string
	HostEnviron    []string
	Timeout        time.Duration
	MaxOutputBytes int64
}

// Result is bounded evidence from one installer execution.
type Result struct {
	ExitCode         int    `json:"exit_code"`
	StdoutTail       string `json:"stdout_tail,omitempty"`
	StderrTail       string `json:"stderr_tail,omitempty"`
	TimedOut         bool   `json:"timed_out"`
	Canceled         bool   `json:"canceled"`
	StartedAt        string `json:"started_at"`
	FinishedAt       string `json:"finished_at"`
	Confined         bool   `json:"confined,omitempty"`
	SandboxSessionID string `json:"sandbox_session_id,omitempty"`
}

// Executor runs an installer spec. Production implementations delegate to internal/runtimeexec.
type Executor interface {
	Run(ctx context.Context, spec Spec) (Result, error)
}

// SandboxOptions binds an installer Mediator invocation to mandatory CONFINED execution.
type SandboxOptions struct {
	Profile      *sandbox.Profile
	AuditPath    string
	AuditJournal *audit.Journal
	StateDir     string
	IdentityDir  string
	ApprovalDir  string
	SnapshotDir  string
	RecoveryDir  string
	TrustRootDir string
	HostContext  *sandbox.HostContext
}

// OSRunner executes the installer via runtimeexec.ModeUnconfined (never OS confinement).
type OSRunner struct{}

// Run implements Executor.
func (OSRunner) Run(ctx context.Context, spec Spec) (Result, error) {
	return runViaRuntimeExec(ctx, spec, nil)
}

// ConfinedRunner executes the installer inside an attested CONFINED sandbox via runtimeexec.
type ConfinedRunner struct {
	Options SandboxOptions
}

// Run implements Executor inside a kernel-enforced sandbox boundary.
func (r ConfinedRunner) Run(ctx context.Context, spec Spec) (Result, error) {
	return runViaRuntimeExec(ctx, spec, &r.Options)
}

func runViaRuntimeExec(ctx context.Context, spec Spec, sb *SandboxOptions) (Result, error) {
	res := Result{StartedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if strings.TrimSpace(spec.Command) == "" {
		return res, errors.New("installer command is required")
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}
	rxSpec := runtimeexec.Spec{
		Mode:        runtimeexec.ModeUnconfined,
		Command:     spec.Command,
		Args:        spec.Args,
		WorkingDir:  spec.Dir,
		AllowedEnv:  spec.AllowedEnv,
		HostEnviron: spec.HostEnviron,
	}
	if sb != nil {
		rxSpec.Mode = runtimeexec.ModeConfined
		rxSpec.Profile = sb.Profile
		rxSpec.AuditPath = sb.AuditPath
		rxSpec.AuditJournal = sb.AuditJournal
		rxSpec.StateDir = sb.StateDir
		rxSpec.IdentityDir = sb.IdentityDir
		rxSpec.ApprovalDir = sb.ApprovalDir
		rxSpec.SnapshotDir = sb.SnapshotDir
		rxSpec.RecoveryDir = sb.RecoveryDir
		rxSpec.TrustRootDir = sb.TrustRootDir
		rxSpec.HostContext = sb.HostContext
	}
	rr, err := runtimeexec.Run(runCtx, rxSpec, spec.MaxOutputBytes)
	res.StartedAt = rr.StartedAt
	res.FinishedAt = rr.FinishedAt
	res.ExitCode = rr.ExitCode
	res.StdoutTail = rr.Stdout
	res.StderrTail = rr.Stderr
	res.TimedOut = rr.TimedOut
	res.Canceled = rr.Canceled
	res.Confined = rr.Confined
	if rr.SandboxResult != nil {
		res.SandboxSessionID = rr.SandboxResult.SessionID
	}
	if err != nil {
		return res, err
	}
	return res, nil
}

// Request is the explicit user intent required to install.
type Request struct {
	// PlanDigest must equal the loaded plan digest: the caller names the exact plan.
	PlanDigest string
	// Confirm is the explicit user authorization to execute.
	Confirm bool
	// ApprovalID and CapabilityToken bind optional Mission 04 single-use capability approval.
	ApprovalID      string
	CapabilityToken *capabilitytoken.Token
}

// Outcome distinguishes authorization, dispatch, installation and verification.
type Outcome struct {
	Authorized           bool   `json:"authorized"`
	Dispatched           bool   `json:"dispatched"`
	Installed            bool   `json:"installed"`
	Verified             bool   `json:"verified"`
	Confined             bool   `json:"confined"`
	SandboxSessionID     string `json:"sandbox_session_id,omitempty"`
	SandboxProfileDigest string `json:"sandbox_profile_digest,omitempty"`
	ApprovalID           string `json:"approval_id,omitempty"`
	CapabilityID         string `json:"capability_id,omitempty"`
	ActionDigest         string `json:"action_digest,omitempty"`
	ReasonCode           string `json:"reason_code"`
	Explanation          string `json:"explanation"`
	PlanID               string `json:"plan_id,omitempty"`
	PlanDigest           string `json:"plan_digest,omitempty"`
	PolicyDigest         string `json:"policy_digest,omitempty"`
	ExitCode             int    `json:"exit_code,omitempty"`
	StdoutTail           string `json:"stdout_tail,omitempty"`
	StderrTail           string `json:"stderr_tail,omitempty"`
	AuditSequence        uint64 `json:"audit_sequence,omitempty"`
	StartedAt            string `json:"started_at,omitempty"`
	FinishedAt           string `json:"finished_at,omitempty"`
}

// Mediator applies one validated plan under one compiled policy.
type Mediator struct {
	Plan            installplan.Plan
	Engine          *supplypolicy.Engine
	Journal         *audit.Journal
	Authorization   *authorization.Service
	RequireApproval bool
	Principal       string
	Executor        Executor
	Store           *artifact.Store
	Sandbox         *SandboxOptions
	SessionID       string
	Mode            string
	// Commands maps ecosystem -> approved installer executable.
	Commands           map[string]string
	OfflineWheelDir    string
	PipTargetDir       string
	OfflineNPMCacheDir string
	AllowedEnv         []string
	HostEnviron        []string
	Timeout            time.Duration
	// PostVerify runs after a successful installer exit. Failure sets Verified=false and
	// records an unknown-outcome audit record; it does not claim the install failed.
	PostVerify func(ctx context.Context, out Outcome) error
	Now        func() time.Time
}

// Apply authorizes and, when explicit confirmation is present, executes the plan.
func (m *Mediator) Apply(ctx context.Context, req Request) (Outcome, error) {
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	out := Outcome{PlanID: m.Plan.PlanID, PlanDigest: m.Plan.PlanDigest}
	if m.Engine == nil {
		return m.deny(out, CodeDeniedPolicy, "no supply-chain policy is compiled")
	}
	out.PolicyDigest = m.Engine.PolicyDigest()

	if err := m.Plan.ValidateStrict(now().UTC(), m.Engine.PolicyDigest()); err != nil {
		return m.deny(out, CodeDeniedPlan, "installation plan rejected: "+err.Error())
	}
	planDec := m.Engine.EvaluatePlanMeta(
		m.Plan.Ecosystem,
		m.Plan.RootIdentity,
		&m.Plan.Graph,
		m.Plan.Verification.ArtifactDigestVerified,
		m.Plan.Verification.ClosureEstablished || m.Plan.Verification.PinnedSetComplete,
		m.Plan.Verification.ProvenanceStatus,
		m.Plan.Verification.VulnerabilityStatus,
		now().UTC(),
	)
	if !planDec.Allowed {
		return m.deny(out, CodeDeniedPolicy, "installation plan violates supply-chain policy: "+planDec.Explanation)
	}
	if !req.Confirm {
		return m.deny(out, CodeDeniedConfirmation, "explicit confirmation is required to install")
	}
	if strings.TrimSpace(req.PlanDigest) == "" || req.PlanDigest != m.Plan.PlanDigest {
		return m.deny(out, CodeDeniedConfirmation, "request does not name the exact plan digest")
	}
	if m.Store == nil {
		return m.deny(out, CodeDeniedArtifact, "no verified artifact store is configured")
	}
	idSep := "@"
	if m.Plan.Ecosystem == pkgid.EcosystemPyPI {
		idSep = "=="
	}
	if _, err := pkgid.Parse(m.Plan.Ecosystem, m.Plan.RootIdentity.CanonicalName+idSep+m.Plan.RootIdentity.ExactVersion, pkgid.Options{}); err != nil {
		return m.deny(out, CodeDeniedPlan, "invalid root package identity: "+err.Error())
	}
	for _, a := range m.Plan.Artifacts {
		d, err := artifact.ParseDigest(a.VerifiedDigest)
		if err != nil {
			return m.deny(out, CodeDeniedArtifact, "artifact "+a.Filename+" has no valid verified digest")
		}
		if _, err := m.Store.Verify(d); err != nil {
			return m.deny(out, CodeDeniedArtifact, "verified artifact "+a.Filename+" is unavailable or was modified: "+err.Error())
		}
	}

	spec, buildOut, ok := m.buildSpec()
	if !ok {
		return m.deny(out, buildOut.ReasonCode, buildOut.Explanation)
	}
	if m.Sandbox != nil {
		if m.Sandbox.Profile == nil {
			return m.deny(out, CodeDeniedConfinement, "sandbox profile is required for confined installation")
		}
		out.SandboxProfileDigest = m.Sandbox.Profile.Digest()
		hc := m.Sandbox.HostContext
		if hc == nil {
			resolved := sandbox.ResolveHostContext(m.Sandbox.AuditPath, m.Sandbox.StateDir, nil, nil, []string{m.Store.Root()}, nil).
				WithAuthStores(m.Sandbox.IdentityDir, m.Sandbox.ApprovalDir).
				WithRecoveryStores(m.Sandbox.SnapshotDir, m.Sandbox.RecoveryDir).
				WithTrustRootStore(m.Sandbox.TrustRootDir)
			hc = &resolved
		} else {
			copyHC := *hc
			if m.Store != nil {
				copyHC.ArtifactDirs = append(append([]string(nil), copyHC.ArtifactDirs...), m.Store.Root())
			}
			copyHC = copyHC.WithAuthStores(m.Sandbox.IdentityDir, m.Sandbox.ApprovalDir)
			if m.Sandbox.SnapshotDir != "" || m.Sandbox.RecoveryDir != "" {
				copyHC = copyHC.WithRecoveryStores(m.Sandbox.SnapshotDir, m.Sandbox.RecoveryDir)
			}
			if m.Sandbox.TrustRootDir != "" {
				copyHC = copyHC.WithTrustRootStore(m.Sandbox.TrustRootDir)
			}
			hc = &copyHC
		}
		if _, err := sandbox.Prepare(sandbox.Request{
			Profile:     *m.Sandbox.Profile,
			Executable:  spec.Command,
			Args:        spec.Args,
			HostEnviron: m.HostEnviron,
			AuditPath:   m.Sandbox.AuditPath,
			StateDir:    m.Sandbox.StateDir,
			HostContext: hc,
		}); err != nil {
			return m.deny(out, CodeDeniedConfinement, "confinement preflight failed: "+err.Error())
		}
	}
	if m.Journal == nil {
		return m.deny(out, CodeDeniedAudit, "mandatory audit journal is not configured")
	}

	var authDec authorization.Decision
	if m.Authorization != nil {
		artMap := make(map[string]string, len(m.Plan.Artifacts))
		for _, a := range m.Plan.Artifacts {
			artMap[a.Name+"@"+a.Version] = a.VerifiedDigest
		}
		target := m.Plan.Ecosystem + "/" + m.Plan.RootIdentity.CanonicalName + "@" + m.Plan.RootIdentity.ExactVersion
		var err error
		authDec, err = m.Authorization.AuthorizeAction(ctx, authorization.ActionRequest{
			Domain:               identity.DomainInstaller,
			Principal:            m.Principal,
			SessionID:            m.SessionID,
			Audience:             "kernveil-installer",
			ActionCategory:       "supply_chain_install",
			TargetSummary:        target,
			PlanID:               m.Plan.PlanID,
			PlanDigest:           m.Plan.PlanDigest,
			SandboxProfileDigest: out.SandboxProfileDigest,
			PolicyVersion:        m.Engine.PolicyVersion(),
			PolicyDigest:         m.Engine.PolicyDigest(),
			Mode:                 m.Mode,
			Action: capabilitytoken.ActionSpec{
				Domain:               identity.DomainInstaller,
				SessionID:            m.SessionID,
				PolicyDigest:         m.Engine.PolicyDigest(),
				PlanID:               m.Plan.PlanID,
				PlanDigest:           m.Plan.PlanDigest,
				Ecosystem:            m.Plan.Ecosystem,
				InputDigest:          m.Plan.InstallInputDigest,
				ArtifactDigests:      artMap,
				TargetDir:            m.Plan.TargetDir,
				SandboxProfileDigest: out.SandboxProfileDigest,
			},
			ConfinementSummary: out.SandboxProfileDigest,
			RequireApproval:    m.RequireApproval,
			ApprovalID:         req.ApprovalID,
			CapabilityToken:    req.CapabilityToken,
		})
		out.ApprovalID = authDec.ApprovalID
		out.CapabilityID = authDec.CapabilityID
		out.ActionDigest = authDec.ActionDigest
		if err != nil || !authDec.Authorized {
			return m.deny(out, authDec.ReasonCode, authDec.Explanation)
		}
	}

	// Mandatory durable authorization evidence precedes dispatch.
	pre, err := m.Journal.Append(ctx, audit.EventInput{
		SessionID:      m.SessionID,
		RequestID:      out.ApprovalID,
		ActionCategory: "supply_chain_install",
		TargetIdentity: m.Plan.Ecosystem + "/" + m.Plan.RootIdentity.CanonicalName + "@" + m.Plan.RootIdentity.ExactVersion,
		PolicyVersion:  m.Engine.PolicyVersion(),
		Decision:       "ALLOW",
		ReasonCode:     CodeAuthorized,
		Outcome:        audit.OutcomeAuthorizedPreDispatch,
		Mode:           m.Mode,
		KeyID:          authDec.KeyID,
		CapabilityID:   authDec.CapabilityID,
		ApprovalID:     authDec.ApprovalID,
		ActionDigest:   authDec.ActionDigest,
		Metadata:       m.auditMetadata(out, spec),
	})
	if err != nil {
		if m.Authorization != nil {
			_ = m.Authorization.RecordOutcome(authDec.Receipt, approval.StatusOutcomeUnknown, "pre-dispatch audit failed")
		}
		return m.deny(out, CodeDeniedAudit, "mandatory pre-dispatch audit failed: "+err.Error())
	}
	out.AuditSequence = pre.Sequence

	disp, err := m.Journal.Append(ctx, audit.EventInput{
		SessionID:      m.SessionID,
		RequestID:      out.ApprovalID,
		ActionCategory: "supply_chain_install",
		TargetIdentity: m.Plan.Ecosystem + "/" + m.Plan.RootIdentity.CanonicalName + "@" + m.Plan.RootIdentity.ExactVersion,
		PolicyVersion:  m.Engine.PolicyVersion(),
		Decision:       "ALLOW",
		ReasonCode:     CodeAuthorized,
		Outcome:        audit.OutcomeDispatched,
		Mode:           m.Mode,
		KeyID:          authDec.KeyID,
		CapabilityID:   authDec.CapabilityID,
		ApprovalID:     authDec.ApprovalID,
		ActionDigest:   authDec.ActionDigest,
		Metadata:       m.auditMetadata(out, spec),
	})
	if err != nil {
		if m.Authorization != nil {
			_ = m.Authorization.RecordOutcome(authDec.Receipt, approval.StatusOutcomeUnknown, "dispatch audit failed")
		}
		out.ReasonCode = CodeDeniedAudit
		out.Explanation = "dispatch audit failed: " + err.Error()
		return out, err
	}
	out.Authorized = true
	out.Dispatched = true
	out.AuditSequence = disp.Sequence

	executor := m.Executor
	if executor == nil {
		if m.Sandbox != nil {
			sb := *m.Sandbox
			if sb.AuditJournal == nil {
				sb.AuditJournal = m.Journal
			}
			executor = ConfinedRunner{Options: sb}
		} else {
			executor = OSRunner{}
		}
	}
	res, runErr := executor.Run(ctx, spec)
	out.ExitCode = res.ExitCode
	out.StdoutTail = res.StdoutTail
	out.StderrTail = res.StderrTail
	out.StartedAt = res.StartedAt
	out.FinishedAt = res.FinishedAt
	out.Confined = res.Confined
	out.SandboxSessionID = res.SandboxSessionID

	switch {
	case res.TimedOut:
		out.ReasonCode = CodeTimedOut
		out.Explanation = "installer exceeded its bounded lifetime"
	case res.Canceled:
		out.ReasonCode = CodeCanceled
		out.Explanation = "installer was canceled"
	case runErr != nil && res.ExitCode == 0 && !res.TimedOut && !res.Canceled:
		out.ReasonCode = CodeUnknown
		if m.Sandbox != nil && !res.Confined {
			out.ReasonCode = CodeDeniedConfinement
		}
		out.Explanation = "installer outcome is unknown: " + runErr.Error()
	case m.Sandbox != nil && !res.Confined:
		out.ReasonCode = CodeDeniedConfinement
		out.Explanation = "confined installer failed to establish attested kernel boundary"
	case res.ExitCode != 0:
		out.ReasonCode = CodeFailed
		out.Explanation = fmt.Sprintf("installer exited with code %d", res.ExitCode)
	default:
		out.Installed = true
		out.ReasonCode = CodeSucceeded
		out.Explanation = "installer exited successfully"
		if m.PostVerify != nil {
			if err := m.PostVerify(ctx, out); err != nil {
				out.Verified = false
				out.ReasonCode = CodePostVerifyFailed
				out.Explanation = "installer succeeded but post-installation verification failed: " + err.Error()
			} else {
				out.Verified = true
			}
		}
	}

	outcome := audit.OutcomeSucceeded
	appStatus := approval.StatusCompleted
	if !out.Installed {
		outcome = audit.OutcomeFailed
		appStatus = approval.StatusFailed
	}
	if out.ReasonCode == CodeUnknown || out.ReasonCode == CodePostVerifyFailed || out.ReasonCode == CodeTimedOut || out.ReasonCode == CodeCanceled {
		outcome = audit.OutcomeUnknown
		appStatus = approval.StatusOutcomeUnknown
	}
	if m.Authorization != nil && authDec.Receipt.CapabilityID != "" {
		_ = m.Authorization.RecordOutcome(authDec.Receipt, appStatus, out.ReasonCode)
	}
	completion, auditErr := m.Journal.Append(ctx, audit.EventInput{
		SessionID:      m.SessionID,
		RequestID:      out.ApprovalID,
		ActionCategory: "supply_chain_install",
		TargetIdentity: m.Plan.Ecosystem + "/" + m.Plan.RootIdentity.CanonicalName + "@" + m.Plan.RootIdentity.ExactVersion,
		PolicyVersion:  m.Engine.PolicyVersion(),
		Decision:       "ALLOW",
		ReasonCode:     out.ReasonCode,
		Outcome:        outcome,
		Mode:           m.Mode,
		KeyID:          authDec.KeyID,
		CapabilityID:   authDec.CapabilityID,
		ApprovalID:     authDec.ApprovalID,
		ActionDigest:   authDec.ActionDigest,
		Metadata:       m.auditMetadata(out, spec),
	})
	if auditErr != nil {
		out.Explanation += "; completion audit failed: " + auditErr.Error()
		return out, auditErr
	}
	out.AuditSequence = completion.Sequence
	if runErr != nil && out.ReasonCode == CodeUnknown {
		return out, runErr
	}
	return out, nil
}

func (m *Mediator) deny(out Outcome, code, reason string) (Outcome, error) {
	out.Authorized = false
	out.Dispatched = false
	out.Installed = false
	out.Verified = false
	out.ReasonCode = code
	out.Explanation = reason
	return out, nil
}

func (m *Mediator) auditMetadata(out Outcome, spec Spec) map[string]any {
	digests := make([]string, 0, len(m.Plan.Artifacts))
	for _, a := range m.Plan.Artifacts {
		digests = append(digests, a.Name+"@"+a.Version+"="+a.VerifiedDigest)
	}
	return map[string]any{
		"plan_id":            m.Plan.PlanID,
		"plan_digest":        m.Plan.PlanDigest,
		"policy_digest":      m.Engine.PolicyDigest(),
		"ecosystem":          m.Plan.Ecosystem,
		"operation":          m.Plan.Operation,
		"artifact_count":     len(m.Plan.Artifacts),
		"artifacts":          strings.Join(digests, " "),
		"installer":          spec.Command,
		"args":               strings.Join(spec.Args, " "),
		"exit_code":          out.ExitCode,
		"installed":          out.Installed,
		"verified":           out.Verified,
		"confined":           out.Confined,
		"sandbox_session_id": out.SandboxSessionID,
	}
}

func (m *Mediator) buildSpec() (Spec, Outcome, bool) {
	spec, err := BuildSpecWithOptions(m.Plan, m.Engine, m.Commands, SpecOptions{
		PipFindLinks: m.OfflineWheelDir,
		PipTargetDir: m.PipTargetDir,
		NPMCacheDir:  m.OfflineNPMCacheDir,
	})
	if err != nil {
		code := CodeDeniedInput
		switch {
		case errors.Is(err, ErrNoInstaller):
			code = CodeDeniedInstaller
		case errors.Is(err, ErrInputChanged):
			code = CodeInputChanged
		case errors.Is(err, ErrUnsupportedOperation):
			code = CodeDeniedInstaller
		}
		return Spec{}, Outcome{ReasonCode: code, Explanation: err.Error()}, false
	}
	spec.AllowedEnv = m.AllowedEnv
	spec.HostEnviron = m.HostEnviron
	spec.Timeout = m.Timeout
	spec.MaxOutputBytes = 64 << 10
	return spec, Outcome{}, true
}

var (
	ErrNoInstaller          = errors.New("no approved installer executable is configured")
	ErrInputChanged         = errors.New("install input changed after planning")
	ErrUnsupportedOperation = errors.New("unsupported installation operation")
)

// SpecOptions binds optional verified offline cache/wheelhouse paths into BuildSpecWithOptions.
type SpecOptions struct {
	PipFindLinks string
	PipTargetDir string
	NPMCacheDir  string
}

// BuildSpec derives the exact non-shell installer invocation for a plan. Callers
// cannot supply arguments; they are derived only from the validated plan and policy.
func BuildSpec(plan installplan.Plan, engine *supplypolicy.Engine, commands map[string]string) (Spec, error) {
	return BuildSpecWithOptions(plan, engine, commands, SpecOptions{})
}

// BuildSpecWithOptions derives the exact non-shell installer invocation with optional
// verified offline cache / wheelhouse bindings.
func BuildSpecWithOptions(plan installplan.Plan, engine *supplypolicy.Engine, commands map[string]string, opts SpecOptions) (Spec, error) {
	if engine == nil {
		return Spec{}, errors.New("no supply-chain policy is compiled")
	}
	command := strings.TrimSpace(commands[plan.Ecosystem])
	if command == "" {
		return Spec{}, fmt.Errorf("%w for %s", ErrNoInstaller, plan.Ecosystem)
	}
	targetDir, err := filepath.Abs(plan.TargetDir)
	if err != nil {
		return Spec{}, fmt.Errorf("invalid target directory: %w", err)
	}
	inputPath := filepath.Join(targetDir, filepath.FromSlash(plan.InstallInput))
	if rel, relErr := filepath.Rel(targetDir, inputPath); relErr != nil || strings.HasPrefix(rel, "..") {
		return Spec{}, errors.New("install input escapes the target directory")
	}
	info, statErr := os.Lstat(inputPath)
	if statErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Spec{}, errors.New("install input is missing, a directory, or a symlink")
	}
	resolvedTarget, rTargetErr := filepath.EvalSymlinks(targetDir)
	resolvedInput, rInputErr := filepath.EvalSymlinks(inputPath)
	if rTargetErr != nil || rInputErr != nil {
		return Spec{}, errors.New("install input path cannot be resolved safely")
	}
	if rel, relErr := filepath.Rel(resolvedTarget, resolvedInput); relErr != nil || strings.HasPrefix(rel, "..") {
		return Spec{}, errors.New("install input escapes the resolved target directory")
	}
	if info.Size() > 8<<20 {
		return Spec{}, errors.New("install input exceeds 8 MiB")
	}
	inputBytes, readErr := os.ReadFile(inputPath)
	if readErr != nil {
		return Spec{}, fmt.Errorf("install input is unreadable: %w", readErr)
	}
	if installplan.InputDigest(inputBytes) != plan.InstallInputDigest {
		return Spec{}, ErrInputChanged
	}

	var args []string
	switch plan.Operation {
	case installplan.OperationNPMCI:
		base := filepath.Base(plan.InstallInput)
		if base != "package-lock.json" && base != "npm-shrinkwrap.json" {
			return Spec{}, errors.New("npm_ci_lockfile requires package-lock.json or npm-shrinkwrap.json")
		}
		args = []string{"ci", "--no-audit", "--no-fund", "--offline"}
		if strings.TrimSpace(opts.NPMCacheDir) != "" {
			args = append(args, "--cache", opts.NPMCacheDir)
		}
		if !engine.Policy().AllowInstallScripts {
			// Disabling lifecycle scripts constrains this mediated run only; it does not
			// prevent later package code execution at import/runtime.
			args = append(args, "--ignore-scripts")
		}
	case installplan.OperationPipInstallHashes:
		args = []string{
			"install",
			"--requirement", inputPath,
			"--require-hashes",
			"--no-deps",
			"--no-index",
			"--only-binary=:all:",
			"--no-input",
			"--disable-pip-version-check",
			"--no-color",
		}
		if strings.TrimSpace(opts.PipFindLinks) != "" {
			args = append(args, "--find-links", opts.PipFindLinks)
		}
		if strings.TrimSpace(opts.PipTargetDir) != "" {
			tgtAbs, terr := filepath.Abs(opts.PipTargetDir)
			if terr != nil {
				return Spec{}, fmt.Errorf("invalid pip target directory: %w", terr)
			}
			rel, relErr := filepath.Rel(targetDir, tgtAbs)
			if relErr != nil || strings.HasPrefix(rel, "..") {
				return Spec{}, errors.New("pip target directory must stay inside target_dir")
			}
			args = append(args, "--target", tgtAbs)
		}
	default:
		return Spec{}, fmt.Errorf("%w: %s", ErrUnsupportedOperation, plan.Operation)
	}
	return Spec{Command: command, Args: args, Dir: targetDir}, nil
}

// SupportedCommandFor reports whether an ecosystem/operation pair is mediated.
func SupportedCommandFor(ecosystem, operation string) bool {
	if ecosystem == pkgid.EcosystemNPM && operation == installplan.OperationNPMCI {
		return true
	}
	return ecosystem == pkgid.EcosystemPyPI && operation == installplan.OperationPipInstallHashes
}
