// Package authorization implements KERNVEIL's unified cryptographic identity,
// single-use capability claim, human-approval creation, and mandatory audit-commit
// orchestration shared across the MCP gateway, supply-chain installer, and confined runtime.
package authorization

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/policy"
)

// ActionRequest describes an exact supervisor-observed operation requiring session
// verification and/or single-use human-approved capability authorization.
type ActionRequest struct {
	Domain               string
	Principal            string
	SessionID            string
	Audience             string
	ActionCategory       string
	ServerID             string
	TargetSummary        string
	ToolName             string
	ToolFingerprint      string
	PlanID               string
	PlanDigest           string
	SandboxProfileDigest string
	PolicyVersion        string
	PolicyDigest         string
	Mode                 string
	Action               capabilitytoken.ActionSpec
	RedactedSummary      map[string]string
	ConfinementSummary   string
	SecurityImpactNote   string

	RequireApproval bool
	ApprovalID      string
	CapabilityToken *capabilitytoken.Token
	RequestTTL      time.Duration
}

// Decision captures the deterministic fail-closed result of AuthorizeAction.
type Decision struct {
	Authorized    bool
	ReasonCode    string
	Explanation   string
	ApprovalID    string
	CapabilityID  string
	KeyID         string
	ActionDigest  string
	SessionID     string
	AuditSequence uint64
	Receipt       approval.ClaimReceipt
}

// Service wires cryptographic keyring, session identities, durable approvals,
// and mandatory hash-chained audit logging.
type Service struct {
	Keyring        *keyring.Store
	Sessions       *identity.SessionStore
	Approvals      *approval.Store
	Audit          *audit.Journal
	RequireSession bool
	Now            func() time.Time
}

// NewService creates a Service over durable stores.
func NewService(kr *keyring.Store, sessions *identity.SessionStore, approvals *approval.Store, auditLog *audit.Journal) *Service {
	return &Service{
		Keyring:   kr,
		Sessions:  sessions,
		Approvals: approvals,
		Audit:     auditLog,
		Now:       time.Now,
	}
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// VerifySession checks session identity validity, Ed25519ctx binding, revocation status,
// domain binding, and policy digest match when sessions are required or present.
func (s *Service) VerifySession(ctx context.Context, sessionID, domain, policyDigest, actionCategory, mode string) error {
	if s == nil {
		return nil
	}
	if s.Sessions == nil {
		if s.RequireSession {
			s.appendAudit(ctx, audit.EventInput{
				SessionID: sessionID, ActionCategory: nonEmpty(actionCategory, "session_verify"),
				TargetIdentity: domain, Decision: config.ActionDeny,
				ReasonCode: policy.ReasonApprovalStorageUnavailable, Outcome: audit.OutcomeIdentityRejected,
				Mode: nonEmpty(mode, config.ModeGateway),
			})
			return errors.New("authorization: cryptographic session store unavailable")
		}
		return nil
	}
	if !s.RequireSession && !strings.HasPrefix(sessionID, "kvs-") {
		return nil
	}
	if s.Approvals != nil {
		rev, err := s.Approvals.IsRevoked("", "", sessionID, "", "")
		if err != nil || rev {
			s.appendAudit(ctx, audit.EventInput{
				SessionID: sessionID, ActionCategory: nonEmpty(actionCategory, "session_verify"),
				TargetIdentity: domain, Decision: config.ActionDeny,
				ReasonCode: policy.ReasonApprovalRevoked, Outcome: audit.OutcomeIdentityRejected,
				Mode: nonEmpty(mode, config.ModeGateway),
			})
			if err != nil {
				return err
			}
			return approval.ErrRevoked
		}
	}
	_, err := s.Sessions.Verify(sessionID, domain, policyDigest, s.Keyring, s.RequireSession, s.nowUTC())
	if err != nil {
		s.appendAudit(ctx, audit.EventInput{
			SessionID: sessionID, ActionCategory: nonEmpty(actionCategory, "session_verify"),
			TargetIdentity: domain, Decision: config.ActionDeny,
			ReasonCode: MapAuthError(err), Outcome: audit.OutcomeIdentityRejected,
			Mode:     nonEmpty(mode, config.ModeGateway),
			Metadata: map[string]any{"detail": err.Error()},
		})
		return err
	}
	return nil
}

// AuthorizeAction verifies session integrity and, when RequireApproval is set,
// either creates a bounded PENDING request (denying fail-closed) or verifies and
// OS-atomically consumes a single-use approval/capability BEFORE committing a mandatory
// pre-dispatch audit record.
func (s *Service) AuthorizeAction(ctx context.Context, req ActionRequest) (Decision, error) {
	if s == nil {
		return Decision{
			Authorized:  false,
			ReasonCode:  policy.ReasonApprovalStorageUnavailable,
			Explanation: "authorization service is nil; failing closed",
		}, errors.New("authorization service is nil")
	}
	now := s.nowUTC()

	if err := s.VerifySession(ctx, req.SessionID, req.Domain, req.PolicyDigest, req.ActionCategory, req.Mode); err != nil {
		return Decision{
			Authorized:  false,
			ReasonCode:  MapAuthError(err),
			Explanation: "cryptographic session verification failed: " + err.Error(),
			SessionID:   req.SessionID,
		}, err
	}

	if !req.RequireApproval {
		return Decision{
			Authorized:  true,
			ReasonCode:  "SESSION_VERIFIED",
			Explanation: "session verified and no human approval required",
			SessionID:   req.SessionID,
		}, nil
	}

	if s.Keyring == nil || s.Approvals == nil {
		return Decision{
			Authorized:  false,
			ReasonCode:  policy.ReasonApprovalStorageUnavailable,
			Explanation: "keyring or approval store is unavailable; failing closed",
			SessionID:   req.SessionID,
		}, errors.New("authorization: keyring and approval stores required for approval enforcement")
	}

	// Missing ApprovalID and CapabilityToken -> create bounded PENDING request and fail closed.
	if strings.TrimSpace(req.ApprovalID) == "" && req.CapabilityToken == nil {
		spec := req.Action
		spec.Domain = req.Domain
		spec.SessionID = req.SessionID
		spec.PolicyDigest = req.PolicyDigest
		created, err := s.Approvals.CreateRequest(approval.CreateInput{
			Principal:           nonEmpty(req.Principal, "local-agent"),
			SessionID:           req.SessionID,
			Domain:              req.Domain,
			TargetSummary:       req.TargetSummary,
			PolicyVersion:       req.PolicyVersion,
			Action:              spec,
			RedactedArgsSummary: req.RedactedSummary,
			ConfinementSummary:  req.ConfinementSummary,
			SecurityImpactNote:  req.SecurityImpactNote,
			TTL:                 req.RequestTTL,
		}, now)
		if err != nil {
			code := MapAuthError(err)
			s.appendAudit(ctx, audit.EventInput{
				SessionID: req.SessionID, ActionCategory: req.ActionCategory,
				ServerID: req.ServerID, TargetIdentity: req.TargetSummary,
				PolicyVersion: req.PolicyVersion, Decision: config.ActionDeny,
				ReasonCode: code, Outcome: audit.OutcomeDenied, Mode: req.Mode,
				ToolFingerprint: req.ToolFingerprint,
				Metadata:        map[string]any{"detail": err.Error()},
			})
			return Decision{
				Authorized:  false,
				ReasonCode:  code,
				Explanation: "unable to record approval request: " + err.Error(),
				SessionID:   req.SessionID,
			}, err
		}
		s.appendAudit(ctx, audit.EventInput{
			SessionID: req.SessionID, RequestID: created.RequestID,
			ActionCategory: req.ActionCategory, ServerID: req.ServerID,
			TargetIdentity: req.TargetSummary, PolicyVersion: req.PolicyVersion,
			Decision: config.ActionDeny, ReasonCode: policy.ReasonApprovalRequired,
			Outcome: audit.OutcomeApprovalRequested, Mode: req.Mode,
			ToolFingerprint: req.ToolFingerprint, ApprovalID: created.RequestID,
			ActionDigest: created.ActionDigest,
			Metadata:     metaStringMap(req.RedactedSummary),
		})
		return Decision{
			Authorized:   false,
			ReasonCode:   policy.ReasonApprovalRequired,
			Explanation:  fmt.Sprintf("explicit human approval required (created request %s)", created.RequestID),
			ApprovalID:   created.RequestID,
			ActionDigest: created.ActionDigest,
			SessionID:    req.SessionID,
		}, nil
	}

	// Claim and atomically consume the single-use grant before ANY downstream dispatch.
	expect := approval.ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience:             req.Audience,
			SessionID:            req.SessionID,
			Domain:               req.Domain,
			PolicyDigest:         req.PolicyDigest,
			ServerID:             req.ServerID,
			ToolName:             req.ToolName,
			ToolFingerprint:      req.ToolFingerprint,
			PlanDigest:           req.PlanDigest,
			SandboxProfileDigest: req.SandboxProfileDigest,
			Action:               req.Action,
		},
	}
	receipt, claimedRec, err := s.Approvals.ClaimSingleUse(req.ApprovalID, req.CapabilityToken, expect, s.Keyring, now)
	if err != nil {
		code := MapAuthError(err)
		var keyID, capID, appID, actDigest string
		appID = req.ApprovalID
		if claimedRec.RequestID != "" {
			appID = claimedRec.RequestID
			capID = claimedRec.CapabilityID
			actDigest = claimedRec.ActionDigest
		}
		if req.CapabilityToken != nil {
			keyID = req.CapabilityToken.KeyID
			capID = req.CapabilityToken.CapabilityID
			actDigest = req.CapabilityToken.ActionDigest
		}
		s.appendAudit(ctx, audit.EventInput{
			SessionID: req.SessionID, RequestID: appID,
			ActionCategory: req.ActionCategory, ServerID: req.ServerID,
			TargetIdentity: req.TargetSummary, PolicyVersion: req.PolicyVersion,
			Decision: config.ActionDeny, ReasonCode: code,
			Outcome: audit.OutcomeCapabilityRejected, Mode: req.Mode,
			ToolFingerprint: req.ToolFingerprint, KeyID: keyID,
			CapabilityID: capID, ApprovalID: appID, ActionDigest: actDigest,
			Metadata: map[string]any{"detail": err.Error()},
		})
		return Decision{
			Authorized:   false,
			ReasonCode:   code,
			Explanation:  "approval/capability claim rejected: " + err.Error(),
			ApprovalID:   appID,
			CapabilityID: capID,
			KeyID:        keyID,
			ActionDigest: actDigest,
			SessionID:    req.SessionID,
		}, err
	}

	// Determine KeyID for audit traceability from approved record or supplied token.
	keyID := ""
	if req.CapabilityToken != nil {
		keyID = req.CapabilityToken.KeyID
	} else if claimedRec.CapabilityToken != nil {
		keyID = claimedRec.CapabilityToken.KeyID
	}

	if s.Audit == nil {
		_, _ = s.Approvals.RecordOutcome(receipt, approval.StatusOutcomeUnknown, "mandatory audit journal unavailable", now)
		return Decision{
			Authorized:   false,
			ReasonCode:   policy.ReasonApprovalStorageUnavailable,
			Explanation:  "mandatory audit journal unavailable after claim; dispatch aborted",
			ApprovalID:   receipt.RequestID,
			CapabilityID: receipt.CapabilityID,
			KeyID:        keyID,
			ActionDigest: receipt.ActionDigest,
			SessionID:    req.SessionID,
			Receipt:      receipt,
		}, errors.New("authorization: mandatory audit journal unavailable")
	}

	ev, auditErr := s.Audit.Append(ctx, audit.EventInput{
		SessionID: req.SessionID, RequestID: receipt.RequestID,
		ActionCategory: req.ActionCategory, ServerID: req.ServerID,
		TargetIdentity: req.TargetSummary, PolicyVersion: req.PolicyVersion,
		Decision: config.ActionAllow, ReasonCode: "APPROVAL_CAPABILITY_CLAIMED",
		Outcome: audit.OutcomeCapabilityClaimed, Mode: req.Mode,
		ToolFingerprint: req.ToolFingerprint, KeyID: keyID,
		CapabilityID: receipt.CapabilityID, ApprovalID: receipt.RequestID,
		ActionDigest: receipt.ActionDigest,
		Metadata:     metaStringMap(req.RedactedSummary),
	})
	if auditErr != nil {
		_, _ = s.Approvals.RecordOutcome(receipt, approval.StatusOutcomeUnknown, "mandatory audit commit failed: "+auditErr.Error(), now)
		return Decision{
			Authorized:   false,
			ReasonCode:   policy.ReasonApprovalStorageUnavailable,
			Explanation:  "mandatory pre-dispatch audit failed; dispatch aborted: " + auditErr.Error(),
			ApprovalID:   receipt.RequestID,
			CapabilityID: receipt.CapabilityID,
			KeyID:        keyID,
			ActionDigest: receipt.ActionDigest,
			SessionID:    req.SessionID,
			Receipt:      receipt,
		}, auditErr
	}

	return Decision{
		Authorized:    true,
		ReasonCode:    "APPROVAL_CAPABILITY_CLAIMED",
		Explanation:   "approval verified, single-use capability claimed, and audit committed",
		ApprovalID:    receipt.RequestID,
		CapabilityID:  receipt.CapabilityID,
		KeyID:         keyID,
		ActionDigest:  receipt.ActionDigest,
		SessionID:     req.SessionID,
		AuditSequence: ev.Sequence,
		Receipt:       receipt,
	}, nil
}

// RecordOutcome records terminal dispatch status on a claimed receipt without ever reopening it.
func (s *Service) RecordOutcome(receipt approval.ClaimReceipt, status, detail string) error {
	if s == nil || s.Approvals == nil || receipt.CapabilityID == "" {
		return nil
	}
	_, err := s.Approvals.RecordOutcome(receipt, status, detail, s.nowUTC())
	return err
}

func (s *Service) appendAudit(ctx context.Context, ev audit.EventInput) {
	if s == nil || s.Audit == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, _ = s.Audit.Append(ctx, ev)
}

// MapAuthError deterministically maps typed keyring/session/capability/approval errors
// to canonical policy reason codes.
func MapAuthError(err error) string {
	switch {
	case err == nil:
		return "OK"
	case errors.Is(err, approval.ErrPending):
		return policy.ReasonApprovalPending
	case errors.Is(err, approval.ErrDenied):
		return policy.ReasonApprovalDenied
	case errors.Is(err, approval.ErrExpired),
		errors.Is(err, capabilitytoken.ErrTokenExpired),
		errors.Is(err, capabilitytoken.ErrTokenNotYetValid),
		errors.Is(err, identity.ErrSessionExpired),
		errors.Is(err, approval.ErrClockRollback),
		errors.Is(err, identity.ErrSessionClockRollback):
		return policy.ReasonApprovalExpired
	case errors.Is(err, approval.ErrRevoked),
		errors.Is(err, keyring.ErrKeyRevoked),
		errors.Is(err, identity.ErrSessionRevoked):
		return policy.ReasonApprovalRevoked
	case errors.Is(err, approval.ErrAlreadyConsumed):
		return policy.ReasonApprovalAlreadyConsumed
	case errors.Is(err, capabilitytoken.ErrPolicyMismatch),
		errors.Is(err, identity.ErrSessionPolicy):
		return policy.ReasonApprovalPolicyChanged
	case errors.Is(err, capabilitytoken.ErrSessionMismatch),
		errors.Is(err, identity.ErrSessionDomain),
		errors.Is(err, identity.ErrSessionNotFound),
		errors.Is(err, identity.ErrSessionUnauth),
		errors.Is(err, identity.ErrSessionTerminated),
		errors.Is(err, identity.ErrSessionInvalid):
		return policy.ReasonApprovalSessionMismatch
	case errors.Is(err, capabilitytoken.ErrSignatureInvalid),
		errors.Is(err, keyring.ErrInvalidSignature):
		return policy.ReasonApprovalSignatureInvalid
	case errors.Is(err, keyring.ErrUnknownIssuer),
		errors.Is(err, keyring.ErrUnknownKey),
		errors.Is(err, keyring.ErrKeyNotActive):
		return policy.ReasonApprovalIssuerUntrusted
	case errors.Is(err, capabilitytoken.ErrActionMismatch),
		errors.Is(err, capabilitytoken.ErrScopeMismatch),
		errors.Is(err, capabilitytoken.ErrDomainMismatch),
		errors.Is(err, capabilitytoken.ErrAudienceMismatch),
		errors.Is(err, approval.ErrSelfApproval):
		return policy.ReasonApprovalScopeMismatch
	default:
		return policy.ReasonApprovalStorageUnavailable
	}
}

func metaStringMap(in map[string]string) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
