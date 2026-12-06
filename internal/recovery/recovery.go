// Package recovery implements immutable, conflict-aware, single-use-approval-bound
// filesystem recovery plans operating strictly inside enrolled target roots via os.Root.
//
// Security boundaries & limitations:
//   - Only local regular files and directories captured inside an enrolled snapshot root
//     are recoverable. Network calls, external APIs, remote MCP mutations, and secrets
//     transmitted outside the host are explicitly non-recoverable.
//   - Symlinks, special files (FIFO/socket/device), and external concurrent edits create
//     fail-closed conflicts requiring manual intervention rather than blind overwrites.
package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/safefs"
	"github.com/aaryx/kernveil/internal/snapshot"
)

const (
	SchemaVersion  = 1
	MaxPlanBytes   = 16 << 20
	DefaultPlanTTL = 15 * time.Minute
	MaxPlanTTL     = 24 * time.Hour

	OpRestoreContent = "RESTORE_CONTENT"
	OpRecreateFile   = "RECREATE_FILE"
	OpRemoveCreated  = "REMOVE_CREATED"
	OpRestoreMode    = "RESTORE_MODE"
	OpEnsureDir      = "ENSURE_DIR"
	OpManualRequired = "MANUAL_INTERVENTION_REQUIRED"

	StatePlanned        = "PLANNED"
	StateValidated      = "VALIDATED"
	StateApproved       = "APPROVED"
	StateApplying       = "APPLYING"
	StateCompleted      = "COMPLETED"
	StatePartial        = "PARTIAL"
	StateOutcomeUnknown = "OUTCOME_UNKNOWN"
	StateConflict       = "CONFLICT"
	StateManualRequired = "MANUAL_INTERVENTION_REQUIRED"
	StateVerified       = "RECOVERED_VERIFIED"
)

var (
	ErrPlanNotFound       = errors.New("recovery: plan not found")
	ErrPlanExpired        = errors.New("recovery: plan is expired")
	ErrPlanCorrupt        = errors.New("recovery: plan or run journal is corrupt")
	ErrConflict           = errors.New("recovery: live workspace conflict detected; refusing blind overwrite")
	ErrUnsupportedTarget  = errors.New("recovery: plan includes non-recoverable symlinks or special nodes")
	ErrApprovalRequired   = errors.New("recovery: cryptographic authorization service and approval are required")
	ErrVerificationFailed = errors.New("recovery: post-recovery state verification failed")
)

// DefaultIrreversibleNotes enumerates external/non-workspace effects never reverted by KERNVEIL.
var DefaultIrreversibleNotes = []string{
	"External HTTP/API requests and remote webhook calls cannot be undone.",
	"Remote MCP tool state mutations outside the enrolled local directory are irreversible.",
	"Secrets or credentials already transmitted out of process cannot be recalled.",
	"Side effects outside the enrolled snapshot root (OS registry, remote DBs, package registries) are excluded.",
}

// PlannedOperation defines one exact, conflict-checked state transition required to restore a path.
type PlannedOperation struct {
	RelPath             string `json:"rel_path"`
	Operation           string `json:"operation"`
	TargetType          string `json:"target_type,omitempty"`
	TargetSHA256        string `json:"target_sha256,omitempty"`
	TargetMode          uint32 `json:"target_mode,omitempty"`
	ExpectedCurrentType string `json:"expected_current_type,omitempty"`
	ExpectedCurrentSHA  string `json:"expected_current_sha256,omitempty"`
	ExpectedCurrentMode uint32 `json:"expected_current_mode,omitempty"`
	Recoverable         bool   `json:"recoverable"`
	Note                string `json:"note,omitempty"`
}

// RecoveryPlan is an immutable, digest-bound specification derived from a verified snapshot and observed delta.
type RecoveryPlan struct {
	SchemaVersion           int                `json:"schema_version"`
	PlanID                  string             `json:"plan_id"`
	PlanDigest              string             `json:"plan_digest"`
	SessionID               string             `json:"session_id,omitempty"`
	SnapshotID              string             `json:"snapshot_id"`
	SnapshotStateDigest     string             `json:"snapshot_state_digest"`
	TargetRoot              string             `json:"target_root"`
	ExpectedPostStateDigest string             `json:"expected_post_state_digest"`
	CreatedAtUTC            string             `json:"created_at_utc"`
	ExpiresAtUTC            string             `json:"expires_at_utc"`
	Operations              []PlannedOperation `json:"operations"`
	RecoverableCount        int                `json:"recoverable_count"`
	NonRecoverableCount     int                `json:"non_recoverable_count"`
	IrreversibleSideEffects []string           `json:"irreversible_side_effects"`
	TrustLimitNote          string             `json:"trust_limit_note"`
}

// ConflictDetail identifies why a path or workspace state refused silent overwrite.
type ConflictDetail struct {
	RelPath  string `json:"rel_path"`
	Reason   string `json:"reason"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

// PreviewResult summarizes a non-destructive dry run against current live disk state.
type PreviewResult struct {
	PlanID                  string             `json:"plan_id"`
	PlanDigest              string             `json:"plan_digest"`
	Ready                   bool               `json:"ready"`
	Expired                 bool               `json:"expired"`
	CurrentLiveStateDigest  string             `json:"current_live_state_digest"`
	Conflicts               []ConflictDetail   `json:"conflicts,omitempty"`
	NonRecoverable          []string           `json:"non_recoverable,omitempty"`
	Operations              []PlannedOperation `json:"operations"`
	IrreversibleSideEffects []string           `json:"irreversible_side_effects"`
}

// ExecutionJournal records durable recovery state transitions for crash/partial forensics.
type ExecutionJournal struct {
	SchemaVersion int      `json:"schema_version"`
	PlanID        string   `json:"plan_id"`
	PlanDigest    string   `json:"plan_digest"`
	State         string   `json:"state"`
	SessionID     string   `json:"session_id,omitempty"`
	ApprovalID    string   `json:"approval_id,omitempty"`
	CapabilityID  string   `json:"capability_id,omitempty"`
	AppliedOps    []string `json:"applied_ops,omitempty"`
	FailedOp      string   `json:"failed_op,omitempty"`
	FailureDetail string   `json:"failure_detail,omitempty"`
	UpdatedAtUTC  string   `json:"updated_at_utc"`
}

// FaultHooks allow deterministic fault injection mid-recovery without bypassing authorization or locks.
type FaultHooks struct {
	BeforeOp     func(index int, op PlannedOperation) error
	BeforeRename func(index int, op PlannedOperation) error
}

// CreatePlanInput parameterizes creating a new immutable recovery plan.
type CreatePlanInput struct {
	SnapshotID    string
	TargetRoot    string
	SessionID     string
	ProtectedDirs []string
	Limits        snapshot.Limits
	TTL           time.Duration
	AuditJournal  *audit.Journal
	Now           time.Time
}

// ApplyInput parameterizes executing an approved recovery plan.
type ApplyInput struct {
	PlanID          string
	Principal       string
	SessionID       string
	PolicyVersion   string
	PolicyDigest    string
	ApprovalID      string
	CapabilityToken *capabilitytoken.Token
	AuthService     *authorization.Service
	Limits          snapshot.Limits
	FaultHooks      *FaultHooks
	Now             time.Time
}

// ApplyResult reports outcome and post-recovery verification state.
type ApplyResult struct {
	PlanID          string           `json:"plan_id"`
	State           string           `json:"state"`
	Verified        bool             `json:"verified"`
	AppliedCount    int              `json:"applied_count"`
	LiveStateDigest string           `json:"live_state_digest"`
	CapabilityID    string           `json:"capability_id,omitempty"`
	AuditSequence   uint64           `json:"audit_sequence,omitempty"`
	Journal         ExecutionJournal `json:"journal"`
	TrustLimitNote  string           `json:"trust_limit_note"`
}

// Store persists recovery plans and execution state journals cleanly outside workspace roots.
type Store struct {
	mu                  sync.Mutex
	dir                 string
	snaps               *snapshot.Store
	beforeApprovedAudit func()
}

// Open opens a recovery store paired with an isolated snapshot store.
func Open(dir string, snapStore *snapshot.Store) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("recovery: store directory is required")
	}
	if snapStore == nil {
		return nil, errors.New("recovery: snapshot store is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: abs, snaps: snapStore}
	if err := s.ensureDirs(); err != nil {
		return nil, err
	}
	return s, nil
}

// Dir returns the resolved store directory.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *Store) plansDir() string { return filepath.Join(s.dir, "plans") }
func (s *Store) runsDir() string  { return filepath.Join(s.dir, "runs") }
func (s *Store) lockPath() string { return filepath.Join(s.dir, ".recovery.lock") }

func (s *Store) ensureDirs() error {
	for _, d := range []string{s.dir, s.plansDir(), s.runsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) acquireLock() (func(), error) {
	s.mu.Lock()
	fl, err := safefs.LockFile(s.lockPath(), 10*time.Second)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("recovery: %w", err)
	}
	return func() {
		_ = fl.Close()
		s.mu.Unlock()
	}, nil
}

func rootLockFile(recoveryDir, targetRoot string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(targetRoot)))
	return filepath.Join(recoveryDir, ".root-"+hex.EncodeToString(sum[:8])+".lock")
}

func newPlanID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kvplan-" + hex.EncodeToString(b[:]), nil
}

// ValidPlanID validates safe plan identifier format to prevent path traversal.
func ValidPlanID(id string) bool {
	if !strings.HasPrefix(id, "kvplan-") || len(id) < 15 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kvplan-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func computePlanDigest(p RecoveryPlan) (string, error) {
	payload := map[string]any{
		"schema_version":             p.SchemaVersion,
		"plan_id":                    p.PlanID,
		"snapshot_id":                p.SnapshotID,
		"snapshot_state_digest":      p.SnapshotStateDigest,
		"target_root":                p.TargetRoot,
		"expected_post_state_digest": p.ExpectedPostStateDigest,
		"created_at_utc":             p.CreatedAtUTC,
		"expires_at_utc":             p.ExpiresAtUTC,
		"operations":                 p.Operations,
	}
	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("kernveil-recovery-plan-v1\x00"))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CreatePlan builds an immutable conflict-bound recovery plan from a verified snapshot vs live root.
func (s *Store) CreatePlan(in CreatePlanInput) (RecoveryPlan, error) {
	if s == nil {
		return RecoveryPlan{}, errors.New("recovery: nil store")
	}
	if err := s.ensureDirs(); err != nil {
		return RecoveryPlan{}, err
	}
	snap, err := s.snaps.VerifySnapshot(in.SnapshotID)
	if err != nil {
		return RecoveryPlan{}, fmt.Errorf("recovery: verify snapshot %s: %w", in.SnapshotID, err)
	}
	targetRoot := strings.TrimSpace(in.TargetRoot)
	if targetRoot == "" {
		targetRoot = snap.TargetRoot
	}
	protected := append([]string{s.dir}, in.ProtectedDirs...)
	absRoot, err := snapshot.ValidateSnapshotRoot(targetRoot, s.snaps.Dir(), protected)
	if err != nil {
		return RecoveryPlan{}, err
	}
	if !sameNormPath(absRoot, snap.TargetRoot) {
		return RecoveryPlan{}, fmt.Errorf("recovery: target_root %q does not match snapshot target_root %q", absRoot, snap.TargetRoot)
	}

	diff, err := s.snaps.DiffLive(snap.SnapshotID, absRoot, in.Limits, false)
	if err != nil {
		return RecoveryPlan{}, err
	}
	liveDigest, err := snapshot.ComputeLiveStateDigest(absRoot, in.Limits)
	if err != nil {
		return RecoveryPlan{}, err
	}

	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultPlanTTL
	}
	if ttl > MaxPlanTTL {
		return RecoveryPlan{}, fmt.Errorf("recovery: TTL %s exceeds max %s", ttl, MaxPlanTTL)
	}
	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}

	var ops []PlannedOperation
	recCnt, nonRecCnt := 0, 0
	for _, d := range diff.Entries {
		var op PlannedOperation
		op.RelPath = d.RelPath
		switch d.Change {
		case snapshot.DiffCreated:
			if d.AfterType == snapshot.EntryUnsupported || !d.Recoverable {
				op.Operation = OpManualRequired
				op.ExpectedCurrentType = d.AfterType
				op.ExpectedCurrentMode = d.AfterMode
				op.Recoverable = false
				op.Note = "unexpected symlink or special file created; refusing automated removal"
			} else {
				op.Operation = OpRemoveCreated
				op.ExpectedCurrentType = d.AfterType
				op.ExpectedCurrentSHA = d.AfterSHA256
				op.ExpectedCurrentMode = d.AfterMode
				op.Recoverable = true
			}
		case snapshot.DiffDeleted:
			op.TargetType = d.BeforeType
			op.TargetSHA256 = d.BeforeSHA256
			op.TargetMode = d.BeforeMode
			switch d.BeforeType {
			case snapshot.EntryDir:
				op.Operation = OpEnsureDir
				op.Recoverable = true
			case snapshot.EntryRegular:
				op.Operation = OpRecreateFile
				op.Recoverable = true
			default:
				op.Operation = OpManualRequired
				op.Recoverable = false
				op.Note = "deleted non-regular node cannot be restored"
			}
		case snapshot.DiffModified:
			if d.BeforeType == snapshot.EntryRegular && d.AfterType == snapshot.EntryRegular {
				op.Operation = OpRestoreContent
				op.TargetType = d.BeforeType
				op.TargetSHA256 = d.BeforeSHA256
				op.TargetMode = d.BeforeMode
				op.ExpectedCurrentType = d.AfterType
				op.ExpectedCurrentSHA = d.AfterSHA256
				op.ExpectedCurrentMode = d.AfterMode
				op.Recoverable = true
			} else {
				op.Operation = OpManualRequired
				op.TargetType = d.BeforeType
				op.ExpectedCurrentType = d.AfterType
				op.Recoverable = false
				op.Note = fmt.Sprintf("type swap (%s -> %s) requires manual review", d.BeforeType, d.AfterType)
			}
		case snapshot.DiffModeChanged:
			if d.BeforeType == snapshot.EntryRegular && d.AfterType == snapshot.EntryRegular {
				op.Operation = OpRestoreMode
				op.TargetType = d.BeforeType
				op.TargetSHA256 = d.BeforeSHA256
				op.TargetMode = d.BeforeMode
				op.ExpectedCurrentType = d.AfterType
				op.ExpectedCurrentSHA = d.AfterSHA256
				op.ExpectedCurrentMode = d.AfterMode
				op.Recoverable = true
			} else if d.BeforeType == snapshot.EntryDir && d.AfterType == snapshot.EntryDir {
				op.Operation = OpEnsureDir
				op.TargetType = d.BeforeType
				op.TargetMode = d.BeforeMode
				op.ExpectedCurrentType = d.AfterType
				op.ExpectedCurrentMode = d.AfterMode
				op.Recoverable = true
			} else {
				op.Operation = OpManualRequired
				op.Recoverable = false
				op.Note = "non-regular mode change requires manual intervention"
			}
		default:
			op.Operation = OpManualRequired
			op.ExpectedCurrentType = d.AfterType
			op.Recoverable = false
			op.Note = d.Note
		}
		if op.Recoverable {
			recCnt++
		} else {
			nonRecCnt++
		}
		ops = append(ops, op)
	}

	planID, err := newPlanID()
	if err != nil {
		return RecoveryPlan{}, err
	}
	plan := RecoveryPlan{
		SchemaVersion:           SchemaVersion,
		PlanID:                  planID,
		SessionID:               strings.TrimSpace(in.SessionID),
		SnapshotID:              snap.SnapshotID,
		SnapshotStateDigest:     snap.StateDigest,
		TargetRoot:              absRoot,
		ExpectedPostStateDigest: liveDigest,
		CreatedAtUTC:            nowUTC.Format(time.RFC3339Nano),
		ExpiresAtUTC:            nowUTC.Add(ttl).Format(time.RFC3339Nano),
		Operations:              ops,
		RecoverableCount:        recCnt,
		NonRecoverableCount:     nonRecCnt,
		IrreversibleSideEffects: append([]string(nil), DefaultIrreversibleNotes...),
		TrustLimitNote:          "Recovery restores regular files and directories within TargetRoot against ExpectedPostStateDigest only; external side effects and concurrent user edits trigger conflict refusal or require manual action.",
	}
	digest, err := computePlanDigest(plan)
	if err != nil {
		return RecoveryPlan{}, err
	}
	plan.PlanDigest = digest

	unlock, err := s.acquireLock()
	if err != nil {
		return RecoveryPlan{}, err
	}
	defer unlock()

	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return RecoveryPlan{}, err
	}
	if err := safefs.WriteAtomicReplace(filepath.Join(s.plansDir(), planID+".json"), append(raw, '\n'), 0o600, ".plan-tmp-*"); err != nil {
		return RecoveryPlan{}, err
	}
	_ = s.saveJournalUnlocked(ExecutionJournal{
		SchemaVersion: SchemaVersion,
		PlanID:        planID,
		PlanDigest:    plan.PlanDigest,
		State:         StatePlanned,
		SessionID:     plan.SessionID,
		UpdatedAtUTC:  nowUTC.Format(time.RFC3339Nano),
	})

	if in.AuditJournal != nil {
		_, _ = in.AuditJournal.Append(context.Background(), audit.EventInput{
			SessionID:      nonEmpty(plan.SessionID, "system"),
			ActionCategory: identity.DomainRecovery,
			TargetIdentity: plan.TargetRoot,
			Decision:       "ALLOW",
			ReasonCode:     "RECOVERY_PLAN_CREATED",
			Outcome:        audit.OutcomeRecoveryPlanned,
			Mode:           "enforce",
			SnapshotID:     plan.SnapshotID,
			RecoveryPlanID: plan.PlanID,
			Metadata: map[string]any{
				"plan_digest":                plan.PlanDigest,
				"expected_post_state_digest": plan.ExpectedPostStateDigest,
				"recoverable_ops":            plan.RecoverableCount,
				"non_recoverable_ops":        plan.NonRecoverableCount,
			},
		})
	}
	return plan, nil
}

// DecodePlan parses and integrity-verifies a RecoveryPlan JSON payload in memory.
func DecodePlan(raw []byte) (RecoveryPlan, error) {
	var plan RecoveryPlan
	if err := safefs.DecodeStrictJSON(raw, MaxPlanBytes, &plan); err != nil {
		return RecoveryPlan{}, fmt.Errorf("%w: %v", ErrPlanCorrupt, err)
	}
	if plan.SchemaVersion != SchemaVersion || !ValidPlanID(plan.PlanID) {
		return RecoveryPlan{}, fmt.Errorf("%w: invalid schema version or plan_id", ErrPlanCorrupt)
	}
	want, err := computePlanDigest(plan)
	if err != nil || want != plan.PlanDigest {
		return RecoveryPlan{}, fmt.Errorf("%w: plan_digest tamper detected", ErrPlanCorrupt)
	}
	return plan, nil
}

// InspectPlan loads and integrity-verifies a persisted recovery plan.
func (s *Store) InspectPlan(planID string) (RecoveryPlan, error) {
	if s == nil {
		return RecoveryPlan{}, errors.New("recovery: nil store")
	}
	if !ValidPlanID(planID) {
		return RecoveryPlan{}, fmt.Errorf("%w: invalid id %q", ErrPlanNotFound, planID)
	}
	raw, err := safefs.ReadBoundedFile(filepath.Join(s.plansDir(), planID+".json"), MaxPlanBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RecoveryPlan{}, ErrPlanNotFound
		}
		return RecoveryPlan{}, err
	}
	plan, err := DecodePlan(raw)
	if err != nil {
		return RecoveryPlan{}, err
	}
	if plan.PlanID != planID {
		return RecoveryPlan{}, fmt.Errorf("%w: plan header mismatch", ErrPlanCorrupt)
	}
	return plan, nil
}

// PreviewPlan conducts a non-destructive os.Root live check reporting all conflicts without mutating disk.
func (s *Store) PreviewPlan(planID string, lim snapshot.Limits, now time.Time) (PreviewResult, error) {
	plan, err := s.InspectPlan(planID)
	if err != nil {
		return PreviewResult{}, err
	}
	return s.previewLoadedPlan(plan, lim, now)
}

func (s *Store) previewLoadedPlan(plan RecoveryPlan, lim snapshot.Limits, now time.Time) (PreviewResult, error) {
	nowUTC := now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	exp, err := time.Parse(time.RFC3339Nano, plan.ExpiresAtUTC)
	if err != nil {
		return PreviewResult{}, fmt.Errorf("%w: invalid expires_at_utc", ErrPlanCorrupt)
	}
	expired := !nowUTC.Before(exp)

	if _, err := s.snaps.VerifySnapshot(plan.SnapshotID); err != nil {
		return PreviewResult{}, fmt.Errorf("recovery: snapshot integrity check failed: %w", err)
	}

	root, err := os.OpenRoot(plan.TargetRoot)
	if err != nil {
		return PreviewResult{}, err
	}
	defer func() { _ = root.Close() }()

	liveDigest, err := snapshot.ComputeLiveStateDigest(plan.TargetRoot, lim)
	if err != nil {
		return PreviewResult{}, err
	}

	prev := PreviewResult{
		PlanID:                  plan.PlanID,
		PlanDigest:              plan.PlanDigest,
		Expired:                 expired,
		CurrentLiveStateDigest:  liveDigest,
		Operations:              plan.Operations,
		IrreversibleSideEffects: plan.IrreversibleSideEffects,
	}

	if liveDigest != plan.ExpectedPostStateDigest {
		prev.Conflicts = append(prev.Conflicts, ConflictDetail{
			RelPath:  ".",
			Reason:   "workspace changed after recovery plan creation",
			Expected: plan.ExpectedPostStateDigest,
			Actual:   liveDigest,
		})
	}

	for _, op := range plan.Operations {
		if !op.Recoverable || op.Operation == OpManualRequired {
			prev.NonRecoverable = append(prev.NonRecoverable, op.RelPath+": "+nonEmpty(op.Note, op.Operation))
			continue
		}
		if err := checkOpPreconditionInRoot(root, op); err != nil {
			prev.Conflicts = append(prev.Conflicts, ConflictDetail{
				RelPath: op.RelPath,
				Reason:  err.Error(),
			})
		}
	}

	prev.Ready = !expired && len(prev.Conflicts) == 0 && len(prev.NonRecoverable) == 0
	return prev, nil
}

func checkOpPreconditionInRoot(root *os.Root, op PlannedOperation) error {
	info, err := root.Lstat(op.RelPath)
	switch op.Operation {
	case OpRecreateFile:
		if err == nil {
			return fmt.Errorf("expected deleted file now exists (mode=%s)", info.Mode())
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case OpEnsureDir:
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("expected dir path blocked by non-directory node (%s)", info.Mode())
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case OpRemoveCreated, OpRestoreContent, OpRestoreMode:
		if err != nil {
			return fmt.Errorf("expected path missing or unreadable: %v", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink detected where regular file/dir expected")
		}
		if op.ExpectedCurrentType == snapshot.EntryDir {
			if !info.IsDir() {
				return errors.New("expected directory changed to non-directory")
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file detected (%s)", info.Mode())
		}
		if op.ExpectedCurrentSHA != "" {
			got, rerr := hashFileInRoot(root, op.RelPath)
			if rerr != nil {
				return rerr
			}
			if got != op.ExpectedCurrentSHA {
				return fmt.Errorf("file modified externally after plan creation (digest %s != %s)", got, op.ExpectedCurrentSHA)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported operation %q", op.Operation)
	}
}

// ApplyPlan executes an approved, conflict-free recovery plan atomically via os.Root
// after claiming its DomainRecovery single-use capability and recording mandatory audit logs.
func (s *Store) ApplyPlan(ctx context.Context, in ApplyInput) (ApplyResult, error) {
	if s == nil {
		return ApplyResult{}, errors.New("recovery: nil store")
	}
	if in.AuthService == nil || in.AuthService.Audit == nil {
		return ApplyResult{}, ErrApprovalRequired
	}
	plan, err := s.InspectPlan(in.PlanID)
	if err != nil {
		return ApplyResult{}, err
	}

	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	exp, err := time.Parse(time.RFC3339Nano, plan.ExpiresAtUTC)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("%w: invalid expiry", ErrPlanCorrupt)
	}
	if !nowUTC.Before(exp) {
		return ApplyResult{}, ErrPlanExpired
	}

	// Acquire exclusive per-target-root lock before live conflict detection and authorization claim.
	rootLock, err := safefs.LockFile(rootLockFile(s.dir, plan.TargetRoot), 10*time.Second)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("recovery: acquire root lock: %w", err)
	}
	defer func() { _ = rootLock.Close() }()

	prev, err := s.previewLoadedPlan(plan, in.Limits, nowUTC)
	if err != nil {
		return ApplyResult{}, err
	}
	if len(prev.NonRecoverable) > 0 {
		_ = s.saveJournalSafe(ExecutionJournal{
			SchemaVersion: SchemaVersion,
			PlanID:        plan.PlanID,
			PlanDigest:    plan.PlanDigest,
			State:         StateManualRequired,
			SessionID:     in.SessionID,
			FailureDetail: strings.Join(prev.NonRecoverable, "; "),
			UpdatedAtUTC:  nowUTC.Format(time.RFC3339Nano),
		})
		_, _ = s.appendAudit(ctx, in.AuthService.Audit, plan, in.SessionID, "", "DENY", "RECOVERY_UNSUPPORTED_NODES", audit.OutcomeRecoveryConflict, nil)
		return ApplyResult{PlanID: plan.PlanID, State: StateManualRequired}, fmt.Errorf("%w: %s", ErrUnsupportedTarget, strings.Join(prev.NonRecoverable, "; "))
	}
	if len(prev.Conflicts) > 0 {
		_ = s.saveJournalSafe(ExecutionJournal{
			SchemaVersion: SchemaVersion,
			PlanID:        plan.PlanID,
			PlanDigest:    plan.PlanDigest,
			State:         StateConflict,
			SessionID:     in.SessionID,
			FailureDetail: prev.Conflicts[0].RelPath + ": " + prev.Conflicts[0].Reason,
			UpdatedAtUTC:  nowUTC.Format(time.RFC3339Nano),
		})
		_, _ = s.appendAudit(ctx, in.AuthService.Audit, plan, in.SessionID, "", "DENY", "RECOVERY_CONFLICT", audit.OutcomeRecoveryConflict, map[string]any{"conflicts": len(prev.Conflicts), "first": prev.Conflicts[0].RelPath})
		return ApplyResult{PlanID: plan.PlanID, State: StateConflict}, fmt.Errorf("%w: %s (%s)", ErrConflict, prev.Conflicts[0].RelPath, prev.Conflicts[0].Reason)
	}

	// Claim single-use DomainRecovery approval + capability BEFORE modifying any workspace file.
	sessionID := nonEmpty(in.SessionID, plan.SessionID)
	dec, err := in.AuthService.AuthorizeAction(ctx, authorization.ActionRequest{
		Domain:          identity.DomainRecovery,
		Principal:       nonEmpty(in.Principal, "operator"),
		SessionID:       sessionID,
		Audience:        "kernveil-recovery",
		ActionCategory:  identity.DomainRecovery,
		TargetSummary:   plan.TargetRoot,
		PlanID:          plan.PlanID,
		PlanDigest:      plan.PlanDigest,
		PolicyVersion:   in.PolicyVersion,
		PolicyDigest:    in.PolicyDigest,
		Mode:            "enforce",
		RequireApproval: true,
		ApprovalID:      in.ApprovalID,
		CapabilityToken: in.CapabilityToken,
		Action: capabilitytoken.ActionSpec{
			Domain:                  identity.DomainRecovery,
			SessionID:               sessionID,
			PolicyDigest:            in.PolicyDigest,
			RecoveryPlanID:          plan.PlanID,
			RecoveryPlanDigest:      plan.PlanDigest,
			TargetRoot:              plan.TargetRoot,
			SnapshotID:              plan.SnapshotID,
			ExpectedPostStateDigest: plan.ExpectedPostStateDigest,
		},
	})
	if err != nil || !dec.Authorized {
		return ApplyResult{PlanID: plan.PlanID, State: StateValidated}, fmt.Errorf("%w: %v (%s)", ErrApprovalRequired, err, dec.ReasonCode)
	}

	jrn := ExecutionJournal{
		SchemaVersion: SchemaVersion,
		PlanID:        plan.PlanID,
		PlanDigest:    plan.PlanDigest,
		State:         StateApplying,
		SessionID:     sessionID,
		ApprovalID:    dec.ApprovalID,
		CapabilityID:  dec.CapabilityID,
		UpdatedAtUTC:  nowUTC.Format(time.RFC3339Nano),
	}
	if err := s.saveJournalSafe(jrn); err != nil {
		_ = in.AuthService.RecordOutcome(dec.Receipt, approval.StatusOutcomeUnknown, "failed to persist APPLYING recovery journal: "+err.Error())
		return ApplyResult{PlanID: plan.PlanID, State: StateOutcomeUnknown, Journal: jrn}, err
	}
	if s.beforeApprovedAudit != nil {
		s.beforeApprovedAudit()
	}
	if _, aerr := s.appendAudit(ctx, in.AuthService.Audit, plan, sessionID, dec.ApprovalID, "ALLOW", "RECOVERY_APPROVED", audit.OutcomeRecoveryApproved, map[string]any{"capability_id": dec.CapabilityID}); aerr != nil {
		jrn.State = StateOutcomeUnknown
		jrn.FailureDetail = "mandatory pre-dispatch recovery audit failed: " + aerr.Error()
		_ = s.saveJournalSafe(jrn)
		_ = in.AuthService.RecordOutcome(dec.Receipt, approval.StatusOutcomeUnknown, jrn.FailureDetail)
		return ApplyResult{PlanID: plan.PlanID, State: StateOutcomeUnknown, Journal: jrn}, aerr
	}

	ordered := orderOperations(plan.Operations)
	root, err := os.OpenRoot(plan.TargetRoot)
	if err != nil {
		jrn.State = StateOutcomeUnknown
		jrn.FailureDetail = err.Error()
		_ = s.saveJournalSafe(jrn)
		_ = in.AuthService.RecordOutcome(dec.Receipt, approval.StatusOutcomeUnknown, err.Error())
		return ApplyResult{PlanID: plan.PlanID, State: StateOutcomeUnknown, Journal: jrn}, err
	}
	defer func() { _ = root.Close() }()

	for idx, op := range ordered {
		if in.FaultHooks != nil && in.FaultHooks.BeforeOp != nil {
			if ferr := in.FaultHooks.BeforeOp(idx, op); ferr != nil {
				return s.handleMidApplyFailure(ctx, in, plan, dec, jrn, op, ferr)
			}
		}
		if err := s.executeSingleOp(root, plan.TargetRoot, idx, op, in.FaultHooks); err != nil {
			return s.handleMidApplyFailure(ctx, in, plan, dec, jrn, op, err)
		}
		jrn.AppliedOps = append(jrn.AppliedOps, op.Operation+":"+op.RelPath)
		jrn.UpdatedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
		_ = s.saveJournalSafe(jrn)
	}

	_, _ = s.appendAudit(ctx, in.AuthService.Audit, plan, sessionID, dec.ApprovalID, "ALLOW", "RECOVERY_APPLIED", audit.OutcomeRecoveryApplied, map[string]any{"applied_ops": len(ordered), "capability_id": dec.CapabilityID})

	// Mandatory post-recovery state verification against snapshot StateDigest.
	liveDigest, verr := s.VerifyRecoveredState(plan.PlanID, in.Limits)
	if verr != nil {
		jrn.State = StatePartial
		jrn.FailureDetail = verr.Error()
		_ = s.saveJournalSafe(jrn)
		_ = in.AuthService.RecordOutcome(dec.Receipt, approval.StatusFailed, verr.Error())
		_, _ = s.appendAudit(ctx, in.AuthService.Audit, plan, sessionID, dec.ApprovalID, "DENY", "RECOVERY_VERIFICATION_FAILED", audit.OutcomeRecoveryPartial, map[string]any{"error": verr.Error()})
		return ApplyResult{PlanID: plan.PlanID, State: StatePartial, AppliedCount: len(ordered), CapabilityID: dec.CapabilityID, Journal: jrn}, verr
	}

	jrn.State = StateVerified
	jrn.UpdatedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	_ = s.saveJournalSafe(jrn)
	_ = in.AuthService.RecordOutcome(dec.Receipt, approval.StatusCompleted, "verified post-recovery state_digest="+liveDigest)
	auditRec, _ := s.appendAudit(ctx, in.AuthService.Audit, plan, sessionID, dec.ApprovalID, "ALLOW", "RECOVERY_VERIFIED", audit.OutcomeRecoveryVerified, map[string]any{"live_state_digest": liveDigest, "capability_id": dec.CapabilityID})

	return ApplyResult{
		PlanID:          plan.PlanID,
		State:           StateVerified,
		Verified:        true,
		AppliedCount:    len(ordered),
		LiveStateDigest: liveDigest,
		CapabilityID:    dec.CapabilityID,
		AuditSequence:   auditRec.Sequence,
		Journal:         jrn,
		TrustLimitNote:  plan.TrustLimitNote,
	}, nil
}

func (s *Store) handleMidApplyFailure(
	ctx context.Context,
	in ApplyInput,
	plan RecoveryPlan,
	dec authorization.Decision,
	jrn ExecutionJournal,
	op PlannedOperation,
	opErr error,
) (ApplyResult, error) {
	jrn.State = StatePartial
	if len(jrn.AppliedOps) == 0 {
		jrn.State = StateOutcomeUnknown
	}
	jrn.FailedOp = op.Operation + ":" + op.RelPath
	jrn.FailureDetail = opErr.Error()
	jrn.UpdatedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	_ = s.saveJournalSafe(jrn)
	_ = in.AuthService.RecordOutcome(dec.Receipt, approval.StatusOutcomeUnknown, jrn.FailedOp+": "+opErr.Error())
	_, _ = s.appendAudit(ctx, in.AuthService.Audit, plan, nonEmpty(in.SessionID, plan.SessionID), dec.ApprovalID, "DENY", "RECOVERY_PARTIAL_FAILURE", audit.OutcomeRecoveryPartial, map[string]any{
		"failed_op":   jrn.FailedOp,
		"applied_ops": len(jrn.AppliedOps),
		"error":       opErr.Error(),
	})
	return ApplyResult{
		PlanID:       plan.PlanID,
		State:        jrn.State,
		AppliedCount: len(jrn.AppliedOps),
		CapabilityID: dec.CapabilityID,
		Journal:      jrn,
	}, fmt.Errorf("recovery: interrupted at %s: %w", jrn.FailedOp, opErr)
}

func (s *Store) executeSingleOp(root *os.Root, targetRoot string, idx int, op PlannedOperation, hooks *FaultHooks) error {
	// Re-check live state immediately prior to single operation inside os.Root.
	if err := checkOpPreconditionInRoot(root, op); err != nil {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	switch op.Operation {
	case OpEnsureDir:
		perm := fs.FileMode(op.TargetMode).Perm()
		if perm == 0 {
			perm = 0o700
		}
		if err := mkdirAllInRoot(root, op.RelPath, perm); err != nil {
			return err
		}
		return safefs.SyncParentDir(filepath.Join(targetRoot, filepath.FromSlash(path.Dir(op.RelPath))))

	case OpRemoveCreated:
		if err := root.Remove(op.RelPath); err != nil {
			return err
		}
		return safefs.SyncParentDir(filepath.Join(targetRoot, filepath.FromSlash(path.Dir(op.RelPath))))

	case OpRestoreMode:
		// Re-write via verified snapshot blob + temp atomic rename to avoid Unix Chmod path race.
		if op.TargetSHA256 == "" {
			return fmt.Errorf("%w: missing target sha256 for mode restore on %s", ErrPlanCorrupt, op.RelPath)
		}
		fallthrough

	case OpRestoreContent, OpRecreateFile:
		data, err := s.snaps.ReadBlobVerified(op.TargetSHA256)
		if err != nil {
			return err
		}
		parentRel := path.Dir(op.RelPath)
		baseName := path.Base(op.RelPath)
		if parentRel != "." && parentRel != "" {
			if err := mkdirAllInRoot(root, parentRel, 0o700); err != nil {
				return err
			}
		}
		subRoot := root
		if parentRel != "." && parentRel != "" {
			opened, err := root.OpenRoot(parentRel)
			if err != nil {
				return err
			}
			defer func() { _ = opened.Close() }()
			subRoot = opened
		}
		// Final pre-rename check inside the leaf os.Root.
		if info, lerr := subRoot.Lstat(baseName); lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("%w: target %s became non-regular (%s)", ErrConflict, op.RelPath, info.Mode())
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}

		tmpName := fmt.Sprintf(".kvrec-%d-%s.tmp", idx, hexPrefix(op.TargetSHA256, 8))
		perm := fs.FileMode(op.TargetMode).Perm()
		if perm == 0 {
			perm = 0o600
		}
		f, err := subRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return err
		}
		keep := false
		defer func() {
			if !keep {
				_ = subRoot.Remove(tmpName)
			}
		}()
		n, werr := f.Write(data)
		if werr != nil {
			_ = f.Close()
			return werr
		}
		if n != len(data) {
			_ = f.Close()
			return io.ErrShortWrite
		}
		if cerr := f.Chmod(perm); cerr != nil && runtime.GOOS != "windows" {
			_ = f.Close()
			return cerr
		}
		if serr := f.Sync(); serr != nil {
			_ = f.Close()
			return serr
		}
		if cerr := f.Close(); cerr != nil {
			return cerr
		}
		if hooks != nil && hooks.BeforeRename != nil {
			if ferr := hooks.BeforeRename(idx, op); ferr != nil {
				return ferr
			}
		}
		parentHostDir := subRoot.Name()
		if err := os.Rename(filepath.Join(parentHostDir, tmpName), filepath.Join(parentHostDir, baseName)); err != nil {
			return err
		}
		keep = true
		return safefs.SyncParentDir(parentHostDir)

	default:
		return fmt.Errorf("%w: operation %s cannot execute automatically", ErrUnsupportedTarget, op.Operation)
	}
}

func mkdirAllInRoot(root *os.Root, relDir string, perm fs.FileMode) error {
	clean := path.Clean(relDir)
	if clean == "." || clean == "" {
		return nil
	}
	parts := strings.Split(clean, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("%w: invalid relative directory %q", ErrPlanCorrupt, relDir)
		}
		if cur == "" {
			cur = p
		} else {
			cur = path.Join(cur, p)
		}
		info, err := root.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("%w: path component %s is not a directory (%s)", ErrConflict, cur, info.Mode())
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if merr := root.Mkdir(cur, perm); merr != nil {
			// Handle benign concurrent creation only if now verified as a real non-symlink dir.
			if again, serr := root.Lstat(cur); serr == nil && again.IsDir() && again.Mode()&os.ModeSymlink == 0 {
				continue
			}
			return merr
		}
	}
	return nil
}

// VerifyRecoveredState compares the live target root against the plan's baseline snapshot state digest.
func (s *Store) VerifyRecoveredState(planID string, lim snapshot.Limits) (string, error) {
	plan, err := s.InspectPlan(planID)
	if err != nil {
		return "", err
	}
	snap, err := s.snaps.VerifySnapshot(plan.SnapshotID)
	if err != nil {
		return "", err
	}
	liveDigest, err := snapshot.ComputeLiveStateDigest(plan.TargetRoot, lim)
	if err != nil {
		return "", err
	}
	if liveDigest != snap.StateDigest {
		return liveDigest, fmt.Errorf("%w: live state digest %s != snapshot state digest %s", ErrVerificationFailed, liveDigest, snap.StateDigest)
	}
	return liveDigest, nil
}

// LoadJournal returns any durable recovery execution journal recorded for planID.
func (s *Store) LoadJournal(planID string) (ExecutionJournal, error) {
	if !ValidPlanID(planID) {
		return ExecutionJournal{}, ErrPlanNotFound
	}
	raw, err := safefs.ReadBoundedFile(filepath.Join(s.runsDir(), planID+".run.json"), MaxPlanBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ExecutionJournal{}, ErrPlanNotFound
		}
		return ExecutionJournal{}, err
	}
	var j ExecutionJournal
	if err := safefs.DecodeStrictJSON(raw, MaxPlanBytes, &j); err != nil {
		return ExecutionJournal{}, err
	}
	return j, nil
}

// ListPlans returns stored recovery plans sorted newest-first.
func (s *Store) ListPlans() ([]RecoveryPlan, error) {
	entries, err := os.ReadDir(s.plansDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []RecoveryPlan
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p, err := s.InspectPlan(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtUTC > out[j].CreatedAtUTC })
	return out, nil
}

func (s *Store) saveJournalUnlocked(j ExecutionJournal) error {
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return safefs.WriteAtomicReplace(filepath.Join(s.runsDir(), j.PlanID+".run.json"), append(raw, '\n'), 0o600, ".run-tmp-*")
}

func (s *Store) saveJournalSafe(j ExecutionJournal) error {
	unlock, err := s.acquireLock()
	if err != nil {
		return err
	}
	defer unlock()
	return s.saveJournalUnlocked(j)
}

func (s *Store) appendAudit(ctx context.Context, j *audit.Journal, plan RecoveryPlan, sessionID, approvalID, decision, reason, outcome string, extra map[string]any) (audit.Record, error) {
	if j == nil {
		return audit.Record{}, nil
	}
	meta := map[string]any{
		"plan_digest": plan.PlanDigest,
	}
	for k, v := range extra {
		meta[k] = v
	}
	return j.Append(ctx, audit.EventInput{
		SessionID:      nonEmpty(sessionID, "system"),
		ActionCategory: identity.DomainRecovery,
		TargetIdentity: plan.TargetRoot,
		Decision:       decision,
		ReasonCode:     reason,
		Outcome:        outcome,
		Mode:           "enforce",
		ApprovalID:     approvalID,
		SnapshotID:     plan.SnapshotID,
		RecoveryPlanID: plan.PlanID,
		Metadata:       meta,
	})
}

func orderOperations(ops []PlannedOperation) []PlannedOperation {
	out := append([]PlannedOperation(nil), ops...)
	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := opPhase(out[i]), opPhase(out[j])
		if pi != pj {
			return pi < pj
		}
		if pi == 3 {
			// Remove deeper paths before parent directories.
			di := strings.Count(out[i].RelPath, "/")
			dj := strings.Count(out[j].RelPath, "/")
			if di != dj {
				return di > dj
			}
		}
		return out[i].RelPath < out[j].RelPath
	})
	return out
}

func opPhase(op PlannedOperation) int {
	switch op.Operation {
	case OpEnsureDir:
		return 0
	case OpRecreateFile, OpRestoreContent, OpRestoreMode:
		return 1
	case OpRemoveCreated:
		if op.ExpectedCurrentType == snapshot.EntryDir {
			return 3
		}
		return 2
	default:
		return 4
	}
}

func hashFileInRoot(root *os.Root, rel string) (string, error) {
	f, err := root.Open(rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, snapshot.DefaultMaxFileBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hexPrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func sameNormPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}
