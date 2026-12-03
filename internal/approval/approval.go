// Package approval implements durable human-in-the-loop approval requests,
// bounded pending queues, revocation ledgers, monotonic clock-rollback guards,
// and OS-atomic cross-process single-use consumption tombstones.
package approval

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/safefs"
)

const (
	SchemaVersion      = 1
	DefaultMaxPending  = 256
	MaxRequestBytes    = 128 * 1024
	MaxRevocationBytes = 1 << 20
	MaxApprovalTTL     = 24 * time.Hour

	StatusPending        = "PENDING"
	StatusApproved       = "APPROVED"
	StatusDenied         = "DENIED"
	StatusExpired        = "EXPIRED"
	StatusRevoked        = "REVOKED"
	StatusClaimed        = "CLAIMED"
	StatusCompleted      = "COMPLETED"
	StatusFailed         = "FAILED"
	StatusOutcomeUnknown = "OUTCOME_UNKNOWN"
)

var (
	ErrNotFound          = errors.New("approval: request not found")
	ErrCorruptState      = errors.New("approval: storage is corrupt or unreadable")
	ErrFloodLimit        = errors.New("approval: pending request limit reached")
	ErrPending           = errors.New("approval: request is still PENDING human approval")
	ErrDenied            = errors.New("approval: request was DENIED")
	ErrExpired           = errors.New("approval: request is EXPIRED")
	ErrRevoked           = errors.New("approval: authorization or scope is REVOKED")
	ErrAlreadyConsumed   = errors.New("approval: single-use grant already consumed or claimed")
	ErrSelfApproval      = errors.New("approval: untrusted requestor cannot approve its own request")
	ErrClockRollback     = errors.New("approval: wall clock rolled back past monotonic floor")
	ErrInvalidTransition = errors.New("approval: invalid state transition")
)

// ApprovalRequest represents one persisted human-approval workflow item.
type ApprovalRequest struct {
	SchemaVersion        int                        `json:"schema_version"`
	RequestID            string                     `json:"request_id"`
	Principal            string                     `json:"principal"`
	SessionID            string                     `json:"session_id"`
	Domain               string                     `json:"domain"`
	TargetSummary        string                     `json:"target_summary"`
	ServerID             string                     `json:"server_id,omitempty"`
	ToolName             string                     `json:"tool_name,omitempty"`
	ToolFingerprint      string                     `json:"tool_fingerprint,omitempty"`
	PlanID               string                     `json:"plan_id,omitempty"`
	PlanDigest           string                     `json:"plan_digest,omitempty"`
	SandboxProfileDigest string                     `json:"sandbox_profile_digest,omitempty"`
	PolicyDigest         string                     `json:"policy_digest"`
	PolicyVersion        string                     `json:"policy_version,omitempty"`
	RequestedScope       string                     `json:"requested_scope"`
	ActionSpec           capabilitytoken.ActionSpec `json:"action_spec"`
	ActionDigest         string                     `json:"action_digest"`
	RedactedArgsSummary  map[string]string          `json:"redacted_args_summary,omitempty"`
	ConfinementSummary   string                     `json:"confinement_summary,omitempty"`
	SecurityImpactNote   string                     `json:"security_impact_note,omitempty"`
	Status               string                     `json:"status"`
	CreatedAtUTC         string                     `json:"created_at_utc"`
	ExpiresAtUTC         string                     `json:"expires_at_utc"`
	UpdatedAtUTC         string                     `json:"updated_at_utc"`

	Approver         string                 `json:"approver,omitempty"`
	DecisionNote     string                 `json:"decision_note,omitempty"`
	DecidedAtUTC     string                 `json:"decided_at_utc,omitempty"`
	CapabilityID     string                 `json:"capability_id,omitempty"`
	CapabilityToken  *capabilitytoken.Token `json:"capability_token,omitempty"`
	ClaimedAtUTC     string                 `json:"claimed_at_utc,omitempty"`
	ClaimedByPID     int                    `json:"claimed_by_pid,omitempty"`
	CompletedAtUTC   string                 `json:"completed_at_utc,omitempty"`
	ExecutionOutcome string                 `json:"execution_outcome,omitempty"`
}

// Redacted returns a copy without the signed bearer CapabilityToken payload for safe inspection/listing.
func (r ApprovalRequest) Redacted() ApprovalRequest {
	cp := r
	cp.CapabilityToken = nil
	cp.ActionSpec.Args = nil
	return cp
}

// CreateInput parameterizes creation of a bounded PENDING approval request.
type CreateInput struct {
	Principal           string
	SessionID           string
	Domain              string
	TargetSummary       string
	RequestedScope      string
	PolicyVersion       string
	Action              capabilitytoken.ActionSpec
	RedactedArgsSummary map[string]string
	ConfinementSummary  string
	SecurityImpactNote  string
	TTL                 time.Duration
}

// RevocationEntry records an explicit administrative revocation.
type RevocationEntry struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // approval | capability | session | key | fingerprint
	Actor     string `json:"actor"`
	Reason    string `json:"reason"`
	RevokedAt string `json:"revoked_at_utc"`
}

// RevocationLedger stores all active revocation markers fail-closed.
type RevocationLedger struct {
	SchemaVersion int                        `json:"schema_version"`
	UpdatedAtUTC  string                     `json:"updated_at_utc"`
	Entries       map[string]RevocationEntry `json:"entries"`
}

// ClaimReceipt represents an exclusively acquired OS-atomic single-use claim tombstone.
type ClaimReceipt struct {
	ClaimPath    string `json:"claim_path"`
	RequestID    string `json:"request_id"`
	CapabilityID string `json:"capability_id"`
	SessionID    string `json:"session_id"`
	ActionDigest string `json:"action_digest"`
	PID          int    `json:"pid"`
	ClaimedAtUTC string `json:"claimed_at_utc"`
}

type claimFilePayload struct {
	CapabilityID string `json:"capability_id"`
	RequestID    string `json:"request_id"`
	SessionID    string `json:"session_id"`
	ActionDigest string `json:"action_digest"`
	PID          int    `json:"pid"`
	ClaimedAtUTC string `json:"claimed_at_utc"`
}

type clockFloor struct {
	LastObservedUTC string `json:"last_observed_utc"`
}

type terminalFileMeta struct {
	size    int64
	modNano int64
}

// Store manages durable approval requests, single-use claim tombstones, revocations,
// and monotonic clock tracking inside dir.
type Store struct {
	mu          sync.Mutex
	dir         string
	maxPending  int
	dirsReady   bool
	terminalReq map[string]terminalFileMeta
}

// Open opens and structurally validates an approval store directory.
func Open(dir string, maxPending int) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("approval: directory path is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if maxPending <= 0 {
		maxPending = DefaultMaxPending
	}
	st := &Store{dir: abs, maxPending: maxPending}
	// Fail closed immediately if existing revocations or clock floor files are corrupted,
	// serialized under the cross-process lock when the store directory already exists.
	if _, serr := os.Stat(st.dir); serr == nil {
		unlock, lerr := st.acquireLock()
		if lerr != nil {
			return nil, lerr
		}
		defer unlock()
		if _, err := os.Stat(st.revocationsPath()); err == nil {
			if _, rerr := st.loadRevocationsUnlocked(); rerr != nil {
				return nil, rerr
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: stat revocations: %v", ErrCorruptState, err)
		}
		if _, err := os.Stat(st.clockFloorPath()); err == nil {
			if _, cerr := st.readClockFloorUnlocked(); cerr != nil {
				return nil, cerr
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: stat clock floor: %v", ErrCorruptState, err)
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat store dir: %v", ErrCorruptState, serr)
	}
	return st, nil
}

// Dir returns the resolved store root directory.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *Store) requestsDir() string     { return filepath.Join(s.dir, "requests") }
func (s *Store) claimsDir() string       { return filepath.Join(s.dir, "claims") }
func (s *Store) revocationsPath() string { return filepath.Join(s.dir, "revocations.json") }
func (s *Store) clockFloorPath() string  { return filepath.Join(s.dir, "clock-floor.json") }
func (s *Store) lockPath() string        { return filepath.Join(s.dir, ".approval.lock") }

func (s *Store) requestPath(id string) (string, error) {
	if !validRequestID(id) {
		return "", fmt.Errorf("%w: invalid request id %q", ErrCorruptState, id)
	}
	return filepath.Join(s.requestsDir(), id+".json"), nil
}

func (s *Store) claimPath(capID string) (string, error) {
	if !validClaimID(capID) {
		return "", fmt.Errorf("%w: invalid capability claim id %q", ErrCorruptState, capID)
	}
	return filepath.Join(s.claimsDir(), capID+".claim"), nil
}

func validRequestID(id string) bool {
	if !strings.HasPrefix(id, "kva-") || len(id) < 12 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kva-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func validClaimID(id string) bool {
	if (!strings.HasPrefix(id, "kvc-") && !strings.HasPrefix(id, "kva-")) || len(id) < 12 || len(id) > 64 {
		return false
	}
	for _, r := range id[4:] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func newRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kva-" + hex.EncodeToString(b[:]), nil
}

func (s *Store) ensureDirs() error {
	s.mu.Lock()
	ready := s.dirsReady
	s.mu.Unlock()
	if ready {
		if _, err := os.Stat(s.requestsDir()); err == nil {
			return nil
		}
	}
	for _, d := range []string{s.dir, s.requestsDir(), s.claimsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.dirsReady = true
	s.mu.Unlock()
	return nil
}

// CreateRequest persists a new PENDING approval request bound to the supervisor-computed ActionDigest.
func (s *Store) CreateRequest(in CreateInput, now time.Time) (ApprovalRequest, error) {
	if strings.TrimSpace(in.Principal) == "" || strings.TrimSpace(in.SessionID) == "" || strings.TrimSpace(in.TargetSummary) == "" {
		return ApprovalRequest{}, fmt.Errorf("%w: principal, session_id, and target_summary are required", ErrInvalidTransition)
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if ttl > MaxApprovalTTL {
		return ApprovalRequest{}, fmt.Errorf("%w: TTL %s exceeds max %s", ErrInvalidTransition, ttl, MaxApprovalTTL)
	}
	in.Action.Domain = in.Domain
	in.Action.SessionID = in.SessionID
	if in.Action.ActionSalt == "" {
		salt, err := capabilitytoken.NewActionSalt()
		if err != nil {
			return ApprovalRequest{}, err
		}
		in.Action.ActionSalt = salt
	}
	actionDigest, err := capabilitytoken.ComputeActionDigest(in.Action)
	if err != nil {
		return ApprovalRequest{}, err
	}
	reqID, err := newRequestID()
	if err != nil {
		return ApprovalRequest{}, err
	}

	if err := s.ensureDirs(); err != nil {
		return ApprovalRequest{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer unlock()

	nowUTC := now.UTC()
	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return ApprovalRequest{}, err
	}

	// Enforce bounded pending queue size to mitigate approval flooding without
	// redundantly re-decoding unmodified terminal records.
	pendingCount, err := s.countPendingUnlocked(nowUTC)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if pendingCount >= s.maxPending {
		return ApprovalRequest{}, fmt.Errorf("%w (%d/%d pending)", ErrFloodLimit, pendingCount, s.maxPending)
	}

	// Sanitize ActionSpec args before writing to approval request JSON? Keep empty Args on disk
	// while keeping ActionDigest + Salt + RedactedArgsSummary so raw low-entropy secrets aren't duplicated.
	storedSpec := in.Action
	storedSpec.Args = nil

	ts := nowUTC.Format(time.RFC3339Nano)
	rec := ApprovalRequest{
		SchemaVersion:        SchemaVersion,
		RequestID:            reqID,
		Principal:            in.Principal,
		SessionID:            in.SessionID,
		Domain:               in.Domain,
		TargetSummary:        in.TargetSummary,
		ServerID:             in.Action.ServerID,
		ToolName:             in.Action.ToolName,
		ToolFingerprint:      in.Action.ToolFingerprint,
		PlanID:               nonEmpty(in.Action.PlanID, in.Action.RecoveryPlanID),
		PlanDigest:           nonEmpty(in.Action.PlanDigest, in.Action.RecoveryPlanDigest),
		SandboxProfileDigest: in.Action.SandboxProfileDigest,
		PolicyDigest:         in.Action.PolicyDigest,
		PolicyVersion:        in.PolicyVersion,
		RequestedScope:       nonEmpty(in.RequestedScope, in.Domain+":"+in.TargetSummary),
		ActionSpec:           storedSpec,
		ActionDigest:         actionDigest,
		RedactedArgsSummary:  in.RedactedArgsSummary,
		ConfinementSummary:   in.ConfinementSummary,
		SecurityImpactNote:   in.SecurityImpactNote,
		Status:               StatusPending,
		CreatedAtUTC:         ts,
		ExpiresAtUTC:         nowUTC.Add(ttl).Format(time.RFC3339Nano),
		UpdatedAtUTC:         ts,
	}
	if err := s.saveRequestUnlocked(rec); err != nil {
		return ApprovalRequest{}, err
	}
	return rec, nil
}

// Get loads one redacted approval request, enforcing monotonic clock rollback protection
// and failing closed on corruption.
func (s *Store) Get(id string, now time.Time) (ApprovalRequest, error) {
	if _, err := s.requestPath(id); err != nil {
		return ApprovalRequest{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer unlock()
	nowUTC := now.UTC()
	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return ApprovalRequest{}, err
	}
	rec, err := s.getUnlocked(id, nowUTC)
	if err != nil {
		return ApprovalRequest{}, err
	}
	return rec.Redacted(), nil
}

// List returns redacted approval requests (newest first) optionally filtered by status.
func (s *Store) List(filterStatus string, now time.Time) ([]ApprovalRequest, error) {
	unlock, err := s.acquireLock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	all, err := s.listUnlocked(now.UTC())
	if err != nil {
		return nil, err
	}
	out := make([]ApprovalRequest, 0, len(all))
	for _, r := range all {
		if filterStatus != "" && r.Status != filterStatus {
			continue
		}
		out = append(out, r.Redacted())
	}
	return out, nil
}

// Approve validates administrative preconditions, refuses self-approval, signs a narrow
// single-use Ed25519ctx capability bound to the exact ActionDigest, and saves APPROVED.
func (s *Store) Approve(id, issuer, keyID, approver, audience, note string, ttl time.Duration, kr *keyring.Store, now time.Time) (ApprovalRequest, capabilitytoken.Token, error) {
	if kr == nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, errors.New("approval: keyring store is required to approve")
	}
	if strings.TrimSpace(approver) == "" {
		return ApprovalRequest{}, capabilitytoken.Token{}, errors.New("approval: approver identity is required")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if err := s.ensureDirs(); err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}
	defer unlock()

	nowUTC := now.UTC()
	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}
	ledger, err := s.loadRevocationsUnlocked()
	if err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}
	rec, err := s.getUnlocked(id, nowUTC)
	if err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}
	if rec.Principal == approver {
		return ApprovalRequest{}, capabilitytoken.Token{}, fmt.Errorf("%w: actor %q equals principal %q", ErrSelfApproval, approver, rec.Principal)
	}
	if isRevokedInLedger(ledger, rec.RequestID, "", rec.SessionID, "", rec.ToolFingerprint) {
		return ApprovalRequest{}, capabilitytoken.Token{}, ErrRevoked
	}
	switch rec.Status {
	case StatusPending:
	case StatusExpired:
		return ApprovalRequest{}, capabilitytoken.Token{}, ErrExpired
	case StatusRevoked:
		return ApprovalRequest{}, capabilitytoken.Token{}, ErrRevoked
	case StatusDenied:
		return ApprovalRequest{}, capabilitytoken.Token{}, ErrDenied
	case StatusClaimed, StatusCompleted, StatusFailed, StatusOutcomeUnknown:
		return ApprovalRequest{}, capabilitytoken.Token{}, ErrAlreadyConsumed
	case StatusApproved:
		return ApprovalRequest{}, capabilitytoken.Token{}, fmt.Errorf("%w: already approved", ErrInvalidTransition)
	default:
		return ApprovalRequest{}, capabilitytoken.Token{}, fmt.Errorf("%w: status %q", ErrCorruptState, rec.Status)
	}

	reqExp, _ := time.Parse(time.RFC3339Nano, rec.ExpiresAtUTC)
	capExp := nowUTC.Add(ttl)
	if capExp.After(reqExp) {
		ttl = reqExp.Sub(nowUTC)
	}
	if ttl <= 0 {
		return ApprovalRequest{}, capabilitytoken.Token{}, ErrExpired
	}

	// Build capability using the exact ActionDigest stored on the approved request.
	tok, err := capabilitytoken.IssueWithDigest(kr, capabilitytoken.IssueRequest{
		Issuer:               issuer,
		KeyID:                keyID,
		Subject:              rec.Principal,
		Audience:             nonEmpty(audience, "kernveil-runtime"),
		SessionID:            rec.SessionID,
		Domain:               rec.Domain,
		ResourceIdentity:     rec.TargetSummary,
		ServerID:             rec.ServerID,
		ToolName:             rec.ToolName,
		ToolFingerprint:      rec.ToolFingerprint,
		PlanDigest:           rec.PlanDigest,
		SandboxProfileDigest: rec.SandboxProfileDigest,
		PolicyDigest:         rec.PolicyDigest,
		Action:               rec.ActionSpec,
		TTL:                  ttl,
		MaxUses:              1,
	}, rec.ActionDigest, nowUTC)
	if err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}

	ts := nowUTC.Format(time.RFC3339Nano)
	rec.Status = StatusApproved
	rec.Approver = approver
	rec.DecisionNote = sanitizeNote(note)
	rec.DecidedAtUTC = ts
	rec.UpdatedAtUTC = ts
	rec.CapabilityID = tok.CapabilityID
	rec.CapabilityToken = &tok
	if err := s.saveRequestUnlocked(rec); err != nil {
		return ApprovalRequest{}, capabilitytoken.Token{}, err
	}
	return rec, tok, nil
}

// Deny transitions a PENDING request cleanly to DENIED.
func (s *Store) Deny(id, actor, note string, now time.Time) (ApprovalRequest, error) {
	if err := s.ensureDirs(); err != nil {
		return ApprovalRequest{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer unlock()
	nowUTC := now.UTC()
	rec, err := s.getUnlocked(id, nowUTC)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if rec.Status != StatusPending {
		return ApprovalRequest{}, fmt.Errorf("%w: cannot deny request in state %s", ErrInvalidTransition, rec.Status)
	}
	ts := nowUTC.Format(time.RFC3339Nano)
	rec.Status = StatusDenied
	rec.Approver = actor
	rec.DecisionNote = sanitizeNote(note)
	rec.DecidedAtUTC = ts
	rec.UpdatedAtUTC = ts
	if err := s.saveRequestUnlocked(rec); err != nil {
		return ApprovalRequest{}, err
	}
	return rec, nil
}

// RevokeTarget durably records revocation in revocations.json and transitions pending/approved requests.
func (s *Store) RevokeTarget(kind, id, actor, reason string, now time.Time) error {
	switch kind {
	case "approval", "capability", "session", "key", "fingerprint":
	default:
		return fmt.Errorf("approval: unsupported revocation kind %q", kind)
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("approval: revocation target id is required")
	}
	if err := s.ensureDirs(); err != nil {
		return err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return err
	}
	defer unlock()

	nowUTC := now.UTC()
	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return err
	}
	ledger, err := s.loadRevocationsUnlocked()
	if err != nil {
		return err
	}
	ts := nowUTC.Format(time.RFC3339Nano)
	key := kind + ":" + id
	ledger.Entries[key] = RevocationEntry{
		ID:        id,
		Kind:      kind,
		Actor:     actor,
		Reason:    sanitizeNote(reason),
		RevokedAt: ts,
	}
	ledger.UpdatedAtUTC = ts
	if err := s.saveRevocationsUnlocked(ledger); err != nil {
		return err
	}

	if kind == "approval" {
		if rec, gerr := s.getUnlocked(id, nowUTC); gerr == nil {
			if rec.Status == StatusPending || rec.Status == StatusApproved {
				rec.Status = StatusRevoked
				rec.DecisionNote = sanitizeNote(reason)
				rec.UpdatedAtUTC = ts
				if rec.CapabilityID != "" {
					ledger.Entries["capability:"+rec.CapabilityID] = RevocationEntry{
						ID: rec.CapabilityID, Kind: "capability", Actor: actor,
						Reason: "parent approval revoked: " + sanitizeNote(reason), RevokedAt: ts,
					}
					_ = s.saveRevocationsUnlocked(ledger)
				}
				return s.saveRequestUnlocked(rec)
			}
		}
	}
	return nil
}

// ClaimExpectation holds supervisor-computed runtime parameters required to claim a grant.
type ClaimExpectation struct {
	Expect capabilitytoken.VerifyExpectation
}

// ClaimSingleUse atomically enforces single-use approval and capability consumption.
// Under a single store lock it validates clock floor, revocations, request state,
// and cryptographic token validity (including canonical ActionDigest), creates the
// OS-atomic O_CREATE|O_EXCL claim tombstone + POSIX parent-dir sync, and commits CLAIMED.
// Across goroutines and separate OS processes, at most ONE contender succeeds per single-use grant.
func (s *Store) ClaimSingleUse(requestID string, capTok *capabilitytoken.Token, req ClaimExpectation, kr *keyring.Store, now time.Time) (ClaimReceipt, ApprovalRequest, error) {
	if kr == nil {
		return ClaimReceipt{}, ApprovalRequest{}, errors.New("approval: keyring store is required")
	}
	if err := s.ensureDirs(); err != nil {
		return ClaimReceipt{}, ApprovalRequest{}, err
	}
	nowUTC := now.UTC()

	unlock, err := s.acquireLock()
	if err != nil {
		return ClaimReceipt{}, ApprovalRequest{}, err
	}
	defer unlock()

	// Step 1: Under store lock check monotonic clock, revocations, request state, and verify capability.
	var rec ApprovalRequest
	var tok capabilitytoken.Token
	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return ClaimReceipt{}, rec, err
	}
	ledger, err := s.loadRevocationsUnlocked()
	if err != nil {
		return ClaimReceipt{}, rec, err
	}
	if requestID != "" {
		r, err := s.getUnlocked(requestID, nowUTC)
		if err != nil {
			return ClaimReceipt{}, rec, err
		}
		rec = r
		if isRevokedInLedger(ledger, rec.RequestID, rec.CapabilityID, rec.SessionID, "", rec.ToolFingerprint) {
			return ClaimReceipt{}, rec, ErrRevoked
		}
		switch rec.Status {
		case StatusApproved:
		case StatusPending:
			return ClaimReceipt{}, rec, ErrPending
		case StatusDenied:
			return ClaimReceipt{}, rec, ErrDenied
		case StatusExpired:
			return ClaimReceipt{}, rec, ErrExpired
		case StatusRevoked:
			return ClaimReceipt{}, rec, ErrRevoked
		case StatusClaimed, StatusCompleted, StatusFailed, StatusOutcomeUnknown:
			return ClaimReceipt{}, rec, ErrAlreadyConsumed
		default:
			return ClaimReceipt{}, rec, fmt.Errorf("%w: unexpected request state %q", ErrCorruptState, rec.Status)
		}
		if capTok != nil {
			if rec.CapabilityID != "" && capTok.CapabilityID != rec.CapabilityID {
				return ClaimReceipt{}, rec, capabilitytoken.ErrScopeMismatch
			}
			tok = *capTok
		} else if rec.CapabilityToken != nil {
			tok = *rec.CapabilityToken
		} else {
			return ClaimReceipt{}, rec, fmt.Errorf("%w: approved request missing capability token", ErrCorruptState)
		}
	} else if capTok != nil {
		tok = *capTok
	} else {
		return ClaimReceipt{}, rec, errors.New("approval: request_id or capability token required")
	}

	if isRevokedInLedger(ledger, requestID, tok.CapabilityID, tok.SessionID, tok.KeyID, tok.ToolFingerprint) {
		return ClaimReceipt{}, rec, ErrRevoked
	}
	if req.Expect.Action.ActionSalt == "" {
		req.Expect.Action.ActionSalt = tok.ActionSalt
	}
	if err := capabilitytoken.VerifyToken(tok, kr, req.Expect, nowUTC); err != nil {
		return ClaimReceipt{}, rec, err
	}

	// Step 2: OS-atomic single-use claim tombstone + parent directory sync (linearization point).
	// If tombstone persistence fails partially after creation, keep it on disk so replay remains blocked.
	cPath, err := s.claimPath(tok.CapabilityID)
	if err != nil {
		return ClaimReceipt{}, rec, err
	}
	payload := claimFilePayload{
		CapabilityID: tok.CapabilityID,
		RequestID:    rec.RequestID,
		SessionID:    tok.SessionID,
		ActionDigest: tok.ActionDigest,
		PID:          os.Getpid(),
		ClaimedAtUTC: nowUTC.Format(time.RFC3339Nano),
	}
	rawClaim, err := json.Marshal(payload)
	if err != nil {
		return ClaimReceipt{}, rec, err
	}
	if err := safefs.WriteExclusiveFile(cPath, append(rawClaim, '\n'), 0o600, false); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ClaimReceipt{}, rec, ErrAlreadyConsumed
		}
		return ClaimReceipt{}, rec, fmt.Errorf("approval: acquire atomic claim tombstone: %w", err)
	}

	// Step 3: Persist CLAIMED state on request while still holding lock. Failure here never clears the claim tombstone.
	if rec.RequestID != "" {
		latest, gerr := s.getUnlocked(rec.RequestID, nowUTC)
		if gerr != nil {
			return ClaimReceipt{}, rec, gerr
		}
		latest.Status = StatusClaimed
		latest.ClaimedAtUTC = payload.ClaimedAtUTC
		latest.ClaimedByPID = payload.PID
		latest.UpdatedAtUTC = payload.ClaimedAtUTC
		if serr := s.saveRequestUnlocked(latest); serr != nil {
			return ClaimReceipt{}, latest, serr
		}
		rec = latest
	}

	return ClaimReceipt{
		ClaimPath:    cPath,
		RequestID:    rec.RequestID,
		CapabilityID: tok.CapabilityID,
		SessionID:    tok.SessionID,
		ActionDigest: tok.ActionDigest,
		PID:          payload.PID,
		ClaimedAtUTC: payload.ClaimedAtUTC,
	}, rec, nil
}

// InspectClaim validates and returns the recorded single-use claim tombstone for capabilityID.
// A truncated, empty, or corrupt tombstone returns ErrCorruptState rather than pretending unclaimed.
func (s *Store) InspectClaim(capabilityID string) (ClaimReceipt, error) {
	cPath, err := s.claimPath(capabilityID)
	if err != nil {
		return ClaimReceipt{}, err
	}
	raw, err := safefs.ReadBoundedFile(cPath, MaxRequestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ClaimReceipt{}, ErrNotFound
		}
		return ClaimReceipt{}, fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	var payload claimFilePayload
	if err := safefs.DecodeStrictJSON(raw, MaxRequestBytes, &payload); err != nil {
		return ClaimReceipt{}, fmt.Errorf("%w: corrupt claim tombstone: %v", ErrCorruptState, err)
	}
	if payload.CapabilityID != capabilityID {
		return ClaimReceipt{}, fmt.Errorf("%w: claim capability_id mismatch", ErrCorruptState)
	}
	return ClaimReceipt{
		ClaimPath:    cPath,
		RequestID:    payload.RequestID,
		CapabilityID: payload.CapabilityID,
		SessionID:    payload.SessionID,
		ActionDigest: payload.ActionDigest,
		PID:          payload.PID,
		ClaimedAtUTC: payload.ClaimedAtUTC,
	}, nil
}

// RecordOutcome transitions a claimed approval to COMPLETED, FAILED, or OUTCOME_UNKNOWN.
// It never restores a claimed single-use grant back to APPROVED.
func (s *Store) RecordOutcome(receipt ClaimReceipt, status, outcomeDetail string, now time.Time) (ApprovalRequest, error) {
	switch status {
	case StatusCompleted, StatusFailed, StatusOutcomeUnknown:
	default:
		return ApprovalRequest{}, fmt.Errorf("%w: invalid terminal outcome %q", ErrInvalidTransition, status)
	}
	if receipt.RequestID == "" {
		return ApprovalRequest{}, nil
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer unlock()
	nowUTC := now.UTC()
	rec, err := s.getUnlocked(receipt.RequestID, nowUTC)
	if err != nil {
		return ApprovalRequest{}, err
	}
	ts := nowUTC.Format(time.RFC3339Nano)
	rec.Status = status
	rec.ExecutionOutcome = sanitizeNote(outcomeDetail)
	rec.CompletedAtUTC = ts
	rec.UpdatedAtUTC = ts
	if err := s.saveRequestUnlocked(rec); err != nil {
		return ApprovalRequest{}, err
	}
	return rec, nil
}

// IsRevoked checks revocations fail-closed for any combination of IDs.
func (s *Store) IsRevoked(approvalID, capabilityID, sessionID, keyID, fingerprint string) (bool, error) {
	unlock, err := s.acquireLock()
	if err != nil {
		return true, err
	}
	defer unlock()
	if _, err := os.Stat(s.revocationsPath()); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	ledger, err := s.loadRevocationsUnlocked()
	if err != nil {
		return true, err
	}
	return isRevokedInLedger(ledger, approvalID, capabilityID, sessionID, keyID, fingerprint), nil
}

// DecodeRequest strictly decodes an ApprovalRequest JSON document.
func DecodeRequest(raw []byte) (ApprovalRequest, error) {
	if len(raw) == 0 || len(raw) > MaxRequestBytes {
		return ApprovalRequest{}, ErrCorruptState
	}
	if err := capabilitytoken.RejectDuplicateJSONKeys(raw); err != nil {
		return ApprovalRequest{}, err
	}
	var rec ApprovalRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return ApprovalRequest{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ApprovalRequest{}, errors.New("trailing data after approval request")
	}
	if rec.SchemaVersion != SchemaVersion || !validRequestID(rec.RequestID) {
		return ApprovalRequest{}, ErrCorruptState
	}
	return rec, nil
}

func isRevokedInLedger(l RevocationLedger, approvalID, capID, sessionID, keyID, fp string) bool {
	if len(l.Entries) == 0 {
		return false
	}
	for _, pair := range [][2]string{
		{"approval", approvalID},
		{"capability", capID},
		{"session", sessionID},
		{"key", keyID},
		{"fingerprint", fp},
	} {
		if pair[1] == "" {
			continue
		}
		if _, ok := l.Entries[pair[0]+":"+pair[1]]; ok {
			return true
		}
	}
	return false
}

func normalizeTimedStatus(rec ApprovalRequest, nowUTC time.Time) ApprovalRequest {
	// CLAIMED requests with no recorded completion after process exit stay CLAIMED/OUTCOME_UNKNOWN;
	// never revert them to APPROVED.
	if rec.Status == StatusPending || rec.Status == StatusApproved {
		if exp, err := time.Parse(time.RFC3339Nano, rec.ExpiresAtUTC); err == nil && !nowUTC.Before(exp) {
			rec.Status = StatusExpired
		}
	}
	return rec
}

func (s *Store) getUnlocked(id string, nowUTC time.Time) (ApprovalRequest, error) {
	path, err := s.requestPath(id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	raw, err := readBoundedFile(path, MaxRequestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ApprovalRequest{}, ErrNotFound
		}
		return ApprovalRequest{}, fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	rec, err := DecodeRequest(raw)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	return normalizeTimedStatus(rec, nowUTC), nil
}

func (s *Store) countPendingUnlocked(nowUTC time.Time) (int, error) {
	entries, err := os.ReadDir(s.requestsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	if s.terminalReq == nil {
		s.terminalReq = make(map[string]terminalFileMeta)
	}
	pending := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		info, ierr := e.Info()
		if ierr == nil {
			if tm, ok := s.terminalReq[name]; ok && tm.size == info.Size() && tm.modNano == info.ModTime().UnixNano() {
				continue
			}
		}
		id := strings.TrimSuffix(name, ".json")
		rec, gerr := s.getUnlocked(id, nowUTC)
		if gerr != nil {
			continue
		}
		switch rec.Status {
		case StatusPending:
			pending++
			if pending >= s.maxPending {
				return pending, nil
			}
		case StatusCompleted, StatusDenied, StatusRevoked, StatusExpired:
			if ierr == nil {
				s.terminalReq[name] = terminalFileMeta{size: info.Size(), modNano: info.ModTime().UnixNano()}
			}
		}
	}
	return pending, nil
}

func (s *Store) listUnlocked(nowUTC time.Time) ([]ApprovalRequest, error) {
	entries, err := os.ReadDir(s.requestsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]ApprovalRequest, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		rec, err := s.getUnlocked(id, nowUTC)
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtUTC > out[j].CreatedAtUTC })
	return out, nil
}

func (s *Store) saveRequestUnlocked(rec ApprovalRequest) error {
	path, err := s.requestPath(rec.RequestID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicReplace(path, append(data, '\n'), 0o600)
}

func (s *Store) loadRevocationsUnlocked() (RevocationLedger, error) {
	if _, err := os.Stat(s.revocationsPath()); errors.Is(err, os.ErrNotExist) {
		return RevocationLedger{SchemaVersion: SchemaVersion, Entries: map[string]RevocationEntry{}}, nil
	}
	raw, err := readBoundedFile(s.revocationsPath(), MaxRevocationBytes)
	if err != nil {
		return RevocationLedger{}, fmt.Errorf("%w: read revocations: %v", ErrCorruptState, err)
	}
	if err := capabilitytoken.RejectDuplicateJSONKeys(raw); err != nil {
		return RevocationLedger{}, fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	var ledger RevocationLedger
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ledger); err != nil {
		return RevocationLedger{}, fmt.Errorf("%w: decode revocations: %v", ErrCorruptState, err)
	}
	if ledger.SchemaVersion != SchemaVersion {
		return RevocationLedger{}, fmt.Errorf("%w: unsupported revocations schema %d", ErrCorruptState, ledger.SchemaVersion)
	}
	if ledger.Entries == nil {
		ledger.Entries = map[string]RevocationEntry{}
	}
	return ledger, nil
}

func (s *Store) saveRevocationsUnlocked(l RevocationLedger) error {
	l.SchemaVersion = SchemaVersion
	raw, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicReplace(s.revocationsPath(), append(raw, '\n'), 0o600)
}

func (s *Store) readClockFloorUnlocked() (time.Time, error) {
	raw, err := readBoundedFile(s.clockFloorPath(), 1024)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	var cf clockFloor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cf); err != nil {
		return time.Time{}, fmt.Errorf("%w: decode clock floor: %v", ErrCorruptState, err)
	}
	t, err := time.Parse(time.RFC3339Nano, cf.LastObservedUTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: parse clock floor: %v", ErrCorruptState, err)
	}
	return t, nil
}

func (s *Store) advanceClockFloorUnlocked(nowUTC time.Time) error {
	if _, err := os.Stat(s.clockFloorPath()); err == nil {
		prev, err := s.readClockFloorUnlocked()
		if err != nil {
			return err
		}
		if nowUTC.Add(5 * time.Second).Before(prev) {
			return ErrClockRollback
		}
		if !nowUTC.After(prev) || nowUTC.Sub(prev) < time.Second {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		// Fail closed if clock-floor.json was deleted while persisted requests already exist.
		reqs, lerr := s.listUnlocked(nowUTC)
		if lerr == nil {
			var maxSeen time.Time
			for _, r := range reqs {
				for _, ts := range []string{r.UpdatedAtUTC, r.CreatedAtUTC} {
					if t, terr := time.Parse(time.RFC3339Nano, ts); terr == nil && t.After(maxSeen) {
						maxSeen = t
					}
				}
			}
			if !maxSeen.IsZero() && nowUTC.Add(5*time.Second).Before(maxSeen) {
				return ErrClockRollback
			}
		}
	}
	raw, err := json.Marshal(clockFloor{LastObservedUTC: nowUTC.Format(time.RFC3339Nano)})
	if err != nil {
		return err
	}
	return writeAtomicReplace(s.clockFloorPath(), append(raw, '\n'), 0o600)
}

func (s *Store) acquireLock() (func(), error) {
	s.mu.Lock()
	fl, err := safefs.LockFile(s.lockPath(), 5*time.Second)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("approval: %w", err)
	}
	return func() {
		_ = fl.Close()
		s.mu.Unlock()
	}, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	return safefs.ReadBoundedFile(path, maxBytes)
}

func writeAtomicReplace(target string, data []byte, perm os.FileMode) error {
	return safefs.WriteAtomicReplace(target, data, perm, ".app-tmp-*")
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func sanitizeNote(n string) string {
	n = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(n, "\n", " "), "\r", " "))
	if len(n) > 256 {
		return n[:256]
	}
	return n
}
