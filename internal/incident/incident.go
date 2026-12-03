// Package incident correlates verified hash-chained audit logs, signed checkpoints,
// session identities, redacted approval workflows, and snapshot/recovery references
// into deterministic forensic timelines separating observed evidence from conclusions
// and explicitly recorded evidence gaps.
package incident

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/checkpoint"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

const (
	SchemaVersion = 1

	ClassClean                     = "CLEAN_EXECUTION"
	ClassDenied                    = "DENIED_POLICY"
	ClassAuthFailure               = "CAPABILITY_OR_APPROVAL_FAILURE"
	ClassRecoveryVerified          = "RECOVERY_VERIFIED"
	ClassRecoveryPartialOrConflict = "RECOVERY_PARTIAL_OR_CONFLICT"
	ClassAuditIntegrityAlert       = "AUDIT_INTEGRITY_ALERT"
	ClassIncompleteEvidence        = "INCOMPLETE_EVIDENCE"
)

// ReconstructInput parameterizes deterministic forensic correlation.
type ReconstructInput struct {
	JournalPath      string
	CheckpointPath   string
	SessionDir       string
	ApprovalDir      string
	KeyringStore     *keyring.Store
	AllowRotatedKeys bool
	Filter           audit.QueryFilter
	Now              time.Time
}

// TimelineEntry presents one chronological observed event bound to correlation IDs.
type TimelineEntry struct {
	Sequence       uint64            `json:"sequence"`
	TimestampUTC   string            `json:"timestamp_utc"`
	Subsystem      string            `json:"subsystem"`
	ActionCategory string            `json:"action_category"`
	SessionID      string            `json:"session_id,omitempty"`
	RequestID      string            `json:"request_id,omitempty"`
	ApprovalID     string            `json:"approval_id,omitempty"`
	CapabilityID   string            `json:"capability_id,omitempty"`
	SnapshotID     string            `json:"snapshot_id,omitempty"`
	RecoveryPlanID string            `json:"recovery_plan_id,omitempty"`
	TargetIdentity string            `json:"target_identity"`
	Decision       string            `json:"decision"`
	Outcome        string            `json:"outcome"`
	ReasonCode     string            `json:"reason_code"`
	PolicyVersion  string            `json:"policy_version,omitempty"`
	KeyID          string            `json:"key_id,omitempty"`
	Summary        map[string]string `json:"summary,omitempty"`
}

// DerivedConclusion captures a deterministic classification derived exclusively from
// cited observed sequence numbers and object identifiers (no heuristic risk scores).
type DerivedConclusion struct {
	Code         string   `json:"code"`
	Statement    string   `json:"statement"`
	EvidenceSeqs []uint64 `json:"evidence_seqs,omitempty"`
	EvidenceIDs  []string `json:"evidence_ids,omitempty"`
}

// Report separates observed facts, correlated store records, deterministic conclusions,
// and explicit evidence gaps.
type Report struct {
	SchemaVersion      int                        `json:"schema_version"`
	GeneratedAtUTC     string                     `json:"generated_at_utc"`
	JournalPath        string                     `json:"journal_path"`
	LedgerID           string                     `json:"ledger_id,omitempty"`
	TotalRecordsInLog  int                        `json:"total_records_in_log"`
	AuditChainValid    bool                       `json:"audit_chain_valid"`
	CheckpointChecked  bool                       `json:"checkpoint_checked"`
	CheckpointVerified bool                       `json:"checkpoint_verified"`
	CheckpointStatus   string                     `json:"checkpoint_status,omitempty"`
	Classification     string                     `json:"classification"`
	Sessions           []identity.SessionIdentity `json:"sessions,omitempty"`
	Approvals          []approval.ApprovalRequest `json:"approvals,omitempty"`
	ObservedEvents     []audit.Record             `json:"observed_events"`
	Timeline           []TimelineEntry            `json:"timeline"`
	DerivedConclusions []DerivedConclusion        `json:"derived_conclusions"`
	UnknownGaps        []string                   `json:"unknown_gaps"`
	TrustBoundaryNote  string                     `json:"trust_boundary_note"`
}

// Reconstruct verifies audit integrity (and optional checkpoint continuity), then builds
// a deterministic incident report over bounded matching events.
func Reconstruct(in ReconstructInput) (Report, error) {
	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	rep := Report{
		SchemaVersion:     SchemaVersion,
		GeneratedAtUTC:    nowUTC.Format(time.RFC3339Nano),
		JournalPath:       in.JournalPath,
		Classification:    ClassIncompleteEvidence,
		TrustBoundaryNote: "Observations reflect locally persisted audit records and verified store metadata only; absent an external checkpoint, local history truncation or rewrite cannot be ruled out.",
	}
	if strings.TrimSpace(in.JournalPath) == "" {
		rep.UnknownGaps = append(rep.UnknownGaps, "journal_path not provided")
		return rep, fmt.Errorf("incident: journal_path is required")
	}

	vr, err := audit.VerifyFile(in.JournalPath)
	if err != nil {
		rep.Classification = ClassAuditIntegrityAlert
		rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("unable to verify journal: %v", err))
		return rep, err
	}
	if !vr.Valid {
		rep.Classification = ClassAuditIntegrityAlert
		rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("audit chain verification failed: %s", vr.Error))
		return rep, fmt.Errorf("incident: journal integrity check failed: %s", vr.Error)
	}
	rep.AuditChainValid = true
	rep.TotalRecordsInLog = vr.RecordCount

	if strings.TrimSpace(in.CheckpointPath) != "" {
		rep.CheckpointChecked = true
		if in.KeyringStore == nil {
			rep.Classification = ClassAuditIntegrityAlert
			rep.CheckpointStatus = checkpoint.StatusCheckpointBad
			rep.UnknownGaps = append(rep.UnknownGaps, "checkpoint provided without trusted keyring store")
			return rep, fmt.Errorf("incident: keyring store required to verify checkpoint %s", in.CheckpointPath)
		}
		cp, cerr := checkpoint.LoadAndVerify(in.CheckpointPath, in.KeyringStore, in.AllowRotatedKeys)
		if cerr != nil {
			rep.Classification = ClassAuditIntegrityAlert
			rep.CheckpointStatus = checkpoint.StatusCheckpointBad
			rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("checkpoint verification failed: %v", cerr))
			return rep, cerr
		}
		hres, herr := checkpoint.VerifyJournalHistory(in.JournalPath, cp, in.KeyringStore, in.AllowRotatedKeys)
		rep.CheckpointStatus = hres.DivergenceStatus
		if herr != nil || !hres.Valid {
			rep.Classification = ClassAuditIntegrityAlert
			rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("checkpoint history continuity failed (%s): %s", hres.DivergenceStatus, hres.Error))
			if herr == nil {
				herr = fmt.Errorf("checkpoint continuity failed: %s", hres.DivergenceStatus)
			}
			return rep, herr
		}
		rep.CheckpointVerified = true
	} else {
		rep.CheckpointStatus = "NOT_SUPPLIED"
		rep.UnknownGaps = append(rep.UnknownGaps, "No independent trusted checkpoint supplied; trailing truncation or genesis rewrite cannot be excluded.")
	}

	allRecs, err := audit.ListFile(in.JournalPath, 0)
	if err != nil {
		return rep, err
	}
	for i := len(allRecs) - 1; i >= 0; i-- {
		if allRecs[i].LedgerID != "" {
			rep.LedgerID = allRecs[i].LedgerID
			break
		}
	}

	matched := audit.SearchRecords(allRecs, in.Filter)
	rep.ObservedEvents = matched
	rep.Timeline = make([]TimelineEntry, 0, len(matched))

	sessionIDs := make(map[string]struct{})
	approvalIDs := make(map[string]struct{})

	var denySeqs, authFailSeqs, recoveryConflictSeqs, recoveryVerifiedSeqs, outcomeUnknownSeqs []uint64
	for _, r := range matched {
		if r.SessionID != "" && r.SessionID != "system" {
			sessionIDs[r.SessionID] = struct{}{}
		}
		if r.ApprovalID != "" {
			approvalIDs[r.ApprovalID] = struct{}{}
		}
		rep.Timeline = append(rep.Timeline, TimelineEntry{
			Sequence:       r.Sequence,
			TimestampUTC:   r.TimestampUTC,
			Subsystem:      classifySubsystem(r),
			ActionCategory: r.ActionCategory,
			SessionID:      r.SessionID,
			RequestID:      r.RequestID,
			ApprovalID:     r.ApprovalID,
			CapabilityID:   r.CapabilityID,
			SnapshotID:     r.SnapshotID,
			RecoveryPlanID: r.RecoveryPlanID,
			TargetIdentity: r.TargetIdentity,
			Decision:       r.Decision,
			Outcome:        r.Outcome,
			ReasonCode:     r.ReasonCode,
			PolicyVersion:  r.PolicyVersion,
			KeyID:          r.KeyID,
			Summary:        r.RedactedSummary,
		})

		if strings.EqualFold(r.Decision, "DENY") || r.Outcome == audit.OutcomeDenied || r.Outcome == audit.OutcomeSandboxDenied {
			denySeqs = append(denySeqs, r.Sequence)
		}
		switch r.Outcome {
		case audit.OutcomeIdentityRejected, audit.OutcomeCapabilityRejected, audit.OutcomeApprovalDenied, audit.OutcomeApprovalRevoked:
			authFailSeqs = append(authFailSeqs, r.Sequence)
		case audit.OutcomeOutcomeUnknown, audit.OutcomeRecoveryPartial, audit.OutcomeRecoveryConflict:
			recoveryConflictSeqs = append(recoveryConflictSeqs, r.Sequence)
			if r.Outcome == audit.OutcomeOutcomeUnknown {
				outcomeUnknownSeqs = append(outcomeUnknownSeqs, r.Sequence)
			}
		case audit.OutcomeRecoveryVerified:
			recoveryVerifiedSeqs = append(recoveryVerifiedSeqs, r.Sequence)
		}
	}

	if strings.TrimSpace(in.SessionDir) != "" && len(sessionIDs) > 0 {
		if ss, serr := identity.OpenSessionStore(in.SessionDir); serr == nil {
			for _, sid := range sortedKeys(sessionIDs) {
				if !identity.ValidSessionID(sid) {
					continue
				}
				rec, ierr := ss.Inspect(sid, nowUTC)
				if ierr != nil {
					rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("session %s unreadable or missing (%v)", sid, ierr))
					continue
				}
				rep.Sessions = append(rep.Sessions, rec)
			}
		} else {
			rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("session store %s unavailable (%v)", in.SessionDir, serr))
		}
	}

	if strings.TrimSpace(in.ApprovalDir) != "" && len(approvalIDs) > 0 {
		if as, aerr := approval.Open(in.ApprovalDir, approval.DefaultMaxPending); aerr == nil {
			for _, aid := range sortedKeys(approvalIDs) {
				rec, gerr := as.Get(aid, nowUTC)
				if gerr != nil {
					rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("approval %s unreadable or missing (%v)", aid, gerr))
					continue
				}
				rep.Approvals = append(rep.Approvals, rec)
			}
		} else {
			rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("approval store %s unavailable (%v)", in.ApprovalDir, aerr))
		}
	}

	rep.UnknownGaps = append(rep.UnknownGaps, "External network calls, third-party APIs, and remote MCP side effects cannot be observed or reverted via local logs.")

	switch {
	case len(matched) == 0:
		rep.Classification = ClassIncompleteEvidence
		rep.DerivedConclusions = append(rep.DerivedConclusions, DerivedConclusion{
			Code:      "NO_MATCHING_EVENTS",
			Statement: "Zero audit events matched the supplied reconstruction filter.",
		})
	case len(recoveryConflictSeqs) > 0:
		rep.Classification = ClassRecoveryPartialOrConflict
		rep.DerivedConclusions = append(rep.DerivedConclusions, DerivedConclusion{
			Code:         "PARTIAL_CONFLICT_OR_UNKNOWN",
			Statement:    fmt.Sprintf("Observed %d conflict, partial-recovery, or outcome-unknown events requiring operator inspection.", len(recoveryConflictSeqs)),
			EvidenceSeqs: recoveryConflictSeqs,
		})
	case len(authFailSeqs) > 0:
		rep.Classification = ClassAuthFailure
		rep.DerivedConclusions = append(rep.DerivedConclusions, DerivedConclusion{
			Code:         "AUTHORIZATION_FAILURE_OBSERVED",
			Statement:    fmt.Sprintf("Observed %d session/capability/approval rejection or revocation events.", len(authFailSeqs)),
			EvidenceSeqs: authFailSeqs,
		})
	case len(denySeqs) > 0:
		rep.Classification = ClassDenied
		rep.DerivedConclusions = append(rep.DerivedConclusions, DerivedConclusion{
			Code:         "POLICY_DENIAL_ENFORCED",
			Statement:    fmt.Sprintf("Deterministic policy enforcement blocked %d action(s).", len(denySeqs)),
			EvidenceSeqs: denySeqs,
		})
	case len(recoveryVerifiedSeqs) > 0:
		rep.Classification = ClassRecoveryVerified
		rep.DerivedConclusions = append(rep.DerivedConclusions, DerivedConclusion{
			Code:         "RECOVERY_VERIFIED",
			Statement:    fmt.Sprintf("Observed %d verified workspace recovery event(s).", len(recoveryVerifiedSeqs)),
			EvidenceSeqs: recoveryVerifiedSeqs,
		})
	default:
		rep.Classification = ClassClean
		rep.DerivedConclusions = append(rep.DerivedConclusions, DerivedConclusion{
			Code:      "CLEAN_LOG_SEQUENCE",
			Statement: fmt.Sprintf("Evaluated %d verified audit record(s) with no recorded denials or failures.", len(matched)),
		})
	}
	if len(outcomeUnknownSeqs) > 0 {
		rep.UnknownGaps = append(rep.UnknownGaps, fmt.Sprintf("Event sequence(s) %v terminated in OUTCOME_UNKNOWN; post-crash execution state cannot be assumed clean.", outcomeUnknownSeqs))
	}

	return rep, nil
}

func classifySubsystem(r audit.Record) string {
	switch {
	case r.RecoveryPlanID != "" || strings.HasPrefix(r.Outcome, "RECOVERY_"):
		return "recovery"
	case r.SnapshotID != "" || strings.HasPrefix(r.Outcome, "SNAPSHOT_") || r.Outcome == audit.OutcomeDiffObserved:
		return "snapshot"
	case strings.HasPrefix(r.Outcome, "SANDBOX_"):
		return "sandbox"
	case strings.HasPrefix(r.Outcome, "PACKAGE_") || strings.HasPrefix(r.Outcome, "ARTIFACT_") || strings.HasPrefix(r.Outcome, "INSTALL_PLAN_"):
		return "installer"
	case strings.HasPrefix(r.Outcome, "IDENTITY_") || strings.HasPrefix(r.Outcome, "APPROVAL_") || r.Outcome == audit.OutcomeCapabilityClaimed:
		return "auth"
	default:
		return "gateway"
	}
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FormatReportText formats a crisp human-readable forensic report.
func FormatReportText(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Classification:      %s\n", rep.Classification)
	fmt.Fprintf(&b, "Ledger ID:           %s\n", rep.LedgerID)
	fmt.Fprintf(&b, "Audit Chain Valid:   %t (%d total records)\n", rep.AuditChainValid, rep.TotalRecordsInLog)
	fmt.Fprintf(&b, "Checkpoint Status:   %s (verified=%t)\n", rep.CheckpointStatus, rep.CheckpointVerified)
	fmt.Fprintf(&b, "Observed Events:     %d\n", len(rep.ObservedEvents))
	fmt.Fprintf(&b, "Correlated Sessions: %d\n", len(rep.Sessions))
	fmt.Fprintf(&b, "Correlated Approvals:%d\n", len(rep.Approvals))
	b.WriteString("\nDerived Conclusions:\n")
	for _, c := range rep.DerivedConclusions {
		fmt.Fprintf(&b, "  - [%s] %s (seqs=%v)\n", c.Code, c.Statement, c.EvidenceSeqs)
	}
	b.WriteString("\nUnknowns & Evidence Gaps:\n")
	for _, g := range rep.UnknownGaps {
		fmt.Fprintf(&b, "  - %s\n", g)
	}
	return b.String()
}

// FormatTimelineText formats the chronological timeline table.
func FormatTimelineText(rep Report) string {
	var b strings.Builder
	for _, t := range rep.Timeline {
		fmt.Fprintf(&b, "#%d %s [%s] %s target=%s decision=%s outcome=%s reason=%s",
			t.Sequence, t.TimestampUTC, t.Subsystem, t.ActionCategory, t.TargetIdentity, t.Decision, t.Outcome, t.ReasonCode)
		if t.SessionID != "" {
			fmt.Fprintf(&b, " session=%s", t.SessionID)
		}
		if t.ApprovalID != "" {
			fmt.Fprintf(&b, " approval=%s", t.ApprovalID)
		}
		if t.SnapshotID != "" {
			fmt.Fprintf(&b, " snapshot=%s", t.SnapshotID)
		}
		if t.RecoveryPlanID != "" {
			fmt.Fprintf(&b, " plan=%s", t.RecoveryPlanID)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
