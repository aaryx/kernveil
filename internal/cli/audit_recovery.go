package cli

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/checkpoint"
	"github.com/aaryx/kernveil/internal/evidence"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/incident"
	"github.com/aaryx/kernveil/internal/keyring"
	"github.com/aaryx/kernveil/internal/recovery"
	"github.com/aaryx/kernveil/internal/snapshot"
)

const (
	defaultSnapshotDir = ".kernveil-snapshots"
	defaultRecoveryDir = ".kernveil-recovery"
)

func runAuditM05(sub string, args []string, ioCfg IO) int {
	switch sub {
	case "checkpoint":
		if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil audit checkpoint <create|verify> [flags]"); !ok {
			return code
		}
		switch args[0] {
		case "create":
			fs := flag.NewFlagSet("audit checkpoint create", flag.ContinueOnError)
			fs.SetOutput(ioCfg.Stderr)
			auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
			idDir := fs.String("identity-dir", defaultIdentityDir, "keyring directory")
			issuer := fs.String("issuer", "audit-checkpoint-authority", "checkpoint issuer name")
			keyID := fs.String("key-id", "", "optional PurposeCheckpoint key id")
			outPath := fs.String("out", "", "output checkpoint file path (required)")
			asJSON := fs.Bool("json", false, "output JSON")
			if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
				return code
			}
			if strings.TrimSpace(*outPath) == "" {
				fmt.Fprintln(ioCfg.Stderr, "usage: kernveil audit checkpoint create --audit <path> --out <file> [--identity-dir <dir>] [--issuer <name>] [--key-id <id>] [--json]")
				return ExitUsageOrConfig
			}
			kr, err := keyring.Open(*idDir)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
				return ExitRuntimeError
			}
			cp, err := checkpoint.Create(*auditPath, kr, *issuer, *keyID, *outPath, time.Now().UTC())
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: create checkpoint: %v\n", err)
				return ExitIntegrityFailed
			}
			if *asJSON {
				return writeJSON(ioCfg.Stdout, ioCfg.Stderr, cp)
			}
			fmt.Fprintf(ioCfg.Stdout, "Created checkpoint %s sequence=%d head_hash=%s at %s\n", cp.CheckpointID, cp.Sequence, cp.HeadHash, *outPath)
			return ExitOK

		case "verify":
			fs := flag.NewFlagSet("audit checkpoint verify", flag.ContinueOnError)
			fs.SetOutput(ioCfg.Stderr)
			auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
			cpPath := fs.String("checkpoint", "", "trusted checkpoint file (required)")
			idDir := fs.String("identity-dir", defaultIdentityDir, "keyring directory")
			allowRotated := fs.Bool("allow-rotated", false, "allow rotated checkpoint keys")
			asJSON := fs.Bool("json", false, "output JSON")
			if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
				return code
			}
			if strings.TrimSpace(*cpPath) == "" {
				fmt.Fprintln(ioCfg.Stderr, "usage: kernveil audit checkpoint verify --audit <path> --checkpoint <file> [--identity-dir <dir>] [--allow-rotated] [--json]")
				return ExitUsageOrConfig
			}
			kr, err := keyring.Open(*idDir)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
				return ExitRuntimeError
			}
			cp, err := checkpoint.LoadAndVerify(*cpPath, kr, *allowRotated)
			if err != nil {
				if *asJSON {
					_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"valid": false, "error": err.Error()})
				} else {
					fmt.Fprintf(ioCfg.Stderr, "error: verify checkpoint: %v\n", err)
				}
				return ExitIntegrityFailed
			}
			res, herr := checkpoint.VerifyJournalHistory(*auditPath, cp, kr, *allowRotated)
			if *asJSON {
				code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, res)
				if herr != nil || !res.Valid {
					return ExitIntegrityFailed
				}
				return code
			}
			fmt.Fprintf(ioCfg.Stdout, "Valid: %v Status: %s CheckpointSeq: %d JournalSeq: %d\nNotice: %s\n",
				res.Valid, res.DivergenceStatus, res.CheckpointSequence, res.JournalSequence, res.TrustLimitNote)
			if herr != nil || !res.Valid {
				fmt.Fprintf(ioCfg.Stderr, "Integrity error: %v\n", herr)
				return ExitIntegrityFailed
			}
			return ExitOK

		default:
			fmt.Fprintf(ioCfg.Stderr, "error: unknown audit checkpoint subcommand %q\n", args[0])
			return ExitUsageOrConfig
		}

	case "search":
		fs := flag.NewFlagSet("audit search", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
		sessionID := fs.String("session", "", "filter session id")
		requestID := fs.String("request", "", "filter request id")
		approvalID := fs.String("approval", "", "filter approval id")
		snapshotID := fs.String("snapshot", "", "filter snapshot id")
		planID := fs.String("plan", "", "filter recovery plan id")
		cat := fs.String("category", "", "filter action category")
		outcome := fs.String("outcome", "", "filter outcome")
		decision := fs.String("decision", "", "filter decision")
		limit := fs.Int("limit", 100, "max records")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
			return code
		}
		recs, err := audit.SearchFile(*auditPath, audit.QueryFilter{
			SessionID:      *sessionID,
			RequestID:      *requestID,
			ApprovalID:     *approvalID,
			SnapshotID:     *snapshotID,
			RecoveryPlanID: *planID,
			ActionCategory: *cat,
			Outcome:        *outcome,
			Decision:       *decision,
			Limit:          *limit,
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: search audit: %v\n", err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"records": recs, "count": len(recs)})
		}
		for _, r := range recs {
			fmt.Fprintf(ioCfg.Stdout, "#%d %s %s target=%s decision=%s outcome=%s reason=%s\n",
				r.Sequence, r.TimestampUTC, r.ActionCategory, r.TargetIdentity, r.Decision, r.Outcome, r.ReasonCode)
		}
		return ExitOK

	case "rotate":
		fs := flag.NewFlagSet("audit rotate", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
		reason := fs.String("reason", "operator_rotation", "rotation reason")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
			return code
		}
		j, err := audit.OpenJournal(*auditPath, nil)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open journal: %v\n", err)
			return ExitRuntimeError
		}
		defer func() { _ = j.Close() }()
		sum, contRec, err := j.Rotate(context.Background(), *reason)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: rotate journal: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"archived_segment": sum, "continuation_record": contRec})
		}
		fmt.Fprintf(ioCfg.Stdout, "Rotated journal -> %s (records=%d head_seq=%d)\n", filepath.Base(sum.Path), sum.RecordCount, sum.HeadSequence)
		return ExitOK
	}
	return ExitUsageOrConfig
}

func runIncident(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil incident <inspect|timeline> --audit <path> [flags]"); !ok {
		return code
	}
	if args[0] != "inspect" && args[0] != "timeline" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil incident <inspect|timeline> --audit <path> [flags]")
		return ExitUsageOrConfig
	}
	sub := args[0]
	fs := flag.NewFlagSet("incident "+sub, flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
	cpPath := fs.String("checkpoint", "", "optional signed checkpoint file")
	idDir := fs.String("identity-dir", defaultIdentityDir, "keyring and identity directory")
	appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
	sessionID := fs.String("session", "", "filter session id")
	approvalID := fs.String("approval", "", "filter approval id")
	snapshotID := fs.String("snapshot", "", "filter snapshot id")
	planID := fs.String("plan", "", "filter recovery plan id")
	limit := fs.Int("limit", 250, "max events")
	allowRotated := fs.Bool("allow-rotated", false, "allow rotated checkpoint keys")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
		return code
	}
	var kr *keyring.Store
	if *cpPath != "" {
		var err error
		kr, err = keyring.Open(*idDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
	}
	rep, err := incident.Reconstruct(incident.ReconstructInput{
		JournalPath:      *auditPath,
		CheckpointPath:   *cpPath,
		SessionDir:       filepath.Join(*idDir, "sessions"),
		ApprovalDir:      *appDir,
		KeyringStore:     kr,
		AllowRotatedKeys: *allowRotated,
		Filter: audit.QueryFilter{
			SessionID:      *sessionID,
			ApprovalID:     *approvalID,
			SnapshotID:     *snapshotID,
			RecoveryPlanID: *planID,
			Limit:          *limit,
		},
		Now: time.Now().UTC(),
	})
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, rep)
		if err != nil {
			return ExitIntegrityFailed
		}
		return code
	}
	if err != nil {
		fmt.Fprint(ioCfg.Stderr, incident.FormatReportText(rep))
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitIntegrityFailed
	}
	if sub == "timeline" {
		fmt.Fprint(ioCfg.Stdout, incident.FormatTimelineText(rep))
	} else {
		fmt.Fprint(ioCfg.Stdout, incident.FormatReportText(rep))
	}
	return ExitOK
}

func runEvidence(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil evidence <export|inspect|verify> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("evidence export", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "audit journal path")
		outDir := fs.String("out", "", "output evidence bundle directory (required)")
		idDir := fs.String("identity-dir", defaultIdentityDir, "keyring directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		issuer := fs.String("issuer", "evidence-authority", "PurposeEvidence issuer")
		keyID := fs.String("key-id", "", "optional PurposeEvidence key id")
		cpPath := fs.String("checkpoint", "", "optional checkpoint JSON")
		sessionID := fs.String("session", "", "optional session filter")
		snapshotID := fs.String("snapshot", "", "optional snapshot filter")
		planID := fs.String("plan", "", "optional recovery plan filter")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*outDir) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil evidence export --audit <path> --out <dir> --issuer <name> [--identity-dir <dir>] [--checkpoint <file>] [--json]")
			return ExitUsageOrConfig
		}
		kr, err := keyring.Open(*idDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		m, err := evidence.ExportBundle(evidence.ExportInput{
			OutDir:         *outDir,
			JournalPath:    *auditPath,
			CheckpointPath: *cpPath,
			SessionDir:     filepath.Join(*idDir, "sessions"),
			ApprovalDir:    *appDir,
			KeyringStore:   kr,
			SigningIssuer:  *issuer,
			SigningKeyID:   *keyID,
			Filter: audit.QueryFilter{
				SessionID:      *sessionID,
				SnapshotID:     *snapshotID,
				RecoveryPlanID: *planID,
			},
			Now: time.Now().UTC(),
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: export evidence bundle: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, m)
		}
		fmt.Fprintf(ioCfg.Stdout, "Exported evidence bundle %s scope=%s files=%d -> %s\n", m.BundleID, m.CompletenessScope, len(m.Files), *outDir)
		return ExitOK

	case "inspect":
		fs := flag.NewFlagSet("evidence inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		bundleDir := fs.String("bundle", "", "evidence bundle directory (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*bundleDir) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil evidence inspect --bundle <dir> [--json]")
			return ExitUsageOrConfig
		}
		m, err := evidence.InspectBundle(*bundleDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: inspect bundle: %v\n", err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, m)
		}
		fmt.Fprintf(ioCfg.Stdout, "Bundle: %s Scope: %s Classification: %s Files: %d RedactedSecrets: %v\n",
			m.BundleID, m.CompletenessScope, m.Classification, len(m.Files), m.RedactedSecrets)
		return ExitOK

	case "verify":
		fs := flag.NewFlagSet("evidence verify", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		bundleDir := fs.String("bundle", "", "evidence bundle directory (required)")
		idDir := fs.String("identity-dir", defaultIdentityDir, "trusted keyring directory")
		allowRotated := fs.Bool("allow-rotated", false, "allow rotated evidence keys")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*bundleDir) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil evidence verify --bundle <dir> [--identity-dir <dir>] [--allow-rotated] [--json]")
			return ExitUsageOrConfig
		}
		kr, err := keyring.Open(*idDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		vr, err := evidence.VerifyBundleOffline(*bundleDir, kr, *allowRotated)
		if *asJSON {
			code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, vr)
			if err != nil || !vr.Valid {
				return ExitIntegrityFailed
			}
			return code
		}
		if err != nil || !vr.Valid {
			fmt.Fprintf(ioCfg.Stderr, "INVALID EVIDENCE BUNDLE: %v\n", err)
			return ExitIntegrityFailed
		}
		fmt.Fprintf(ioCfg.Stdout, "VERIFIED evidence bundle %s scope=%s files=%d audit_verified=%v checkpoint_verified=%v\n",
			vr.Manifest.BundleID, vr.Manifest.CompletenessScope, vr.VerifiedFiles, vr.AuditVerified, vr.CheckpointVerified)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown evidence subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runSnapshot(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil snapshot <create|list|inspect|verify|diff> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("snapshot create", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		rootDir := fs.String("root", "", "enrolled target root directory (required)")
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "isolated snapshot store directory")
		trDir := fs.String("trust-root-dir", "", "optional provenance trust-root directory to protect")
		var protectedDirs repeatedFlag
		fs.Var(&protectedDirs, "protected-dir", "additional protected directory excluded/refused as overlap")
		sessionID := fs.String("session", "", "optional session id")
		label := fs.String("label", "", "optional snapshot label")
		rejectSpecials := fs.Bool("reject-specials", false, "fail closed if symlinks or special nodes exist")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*rootDir) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil snapshot create --root <dir> [--snapshot-dir <dir>] [--trust-root-dir <dir>] [--protected-dir <dir>] [--session <id>] [--label <txt>] [--reject-specials] [--json]")
			return ExitUsageOrConfig
		}
		st, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		allProt := append([]string(nil), protectedDirs...)
		if strings.TrimSpace(*trDir) != "" {
			allProt = append(allProt, *trDir)
		}
		m, err := st.Create(snapshot.CreateInput{
			TargetRoot:     *rootDir,
			SessionID:      *sessionID,
			Label:          *label,
			ProtectedDirs:  allProt,
			RejectSpecials: *rejectSpecials,
			Now:            time.Now().UTC(),
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: create snapshot: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, m)
		}
		fmt.Fprintf(ioCfg.Stdout, "Snapshot %s captured files=%d bytes=%d state_digest=%s\n", m.SnapshotID, m.FileCount, m.TotalBytes, m.StateDigest)
		return ExitOK

	case "list":
		fs := flag.NewFlagSet("snapshot list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		st, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		list, err := st.List()
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: list snapshots: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"snapshots": list, "count": len(list)})
		}
		for _, m := range list {
			fmt.Fprintf(ioCfg.Stdout, "%s root=%s files=%d clean=%v created=%s\n", m.SnapshotID, m.TargetRoot, m.FileCount, m.VerifiedClean, m.CreatedAtUTC)
		}
		return ExitOK

	case "inspect", "verify":
		sub := args[0]
		fs := flag.NewFlagSet("snapshot "+sub, flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		id := fs.String("id", "", "snapshot id kvsnap-... (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintf(ioCfg.Stderr, "usage: kernveil snapshot %s --id <kvsnap-...> [--snapshot-dir <dir>] [--json]\n", sub)
			return ExitUsageOrConfig
		}
		st, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		var m snapshot.Manifest
		if sub == "verify" {
			m, err = st.VerifySnapshot(*id)
		} else {
			m, err = st.Get(*id)
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: snapshot %s: %v\n", sub, err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, m)
		}
		fmt.Fprintf(ioCfg.Stdout, "%s verified=%v files=%d unsupported=%d state_digest=%s\n",
			m.SnapshotID, sub == "verify", m.FileCount, m.UnsupportedCnt, m.StateDigest)
		return ExitOK

	case "diff":
		fs := flag.NewFlagSet("snapshot diff", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		before := fs.String("before", "", "baseline snapshot id (required)")
		after := fs.String("after", "", "optional comparison snapshot id (default: live workspace)")
		rootDir := fs.String("root", "", "optional live root override")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*before) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil snapshot diff --before <kvsnap-...> [--after <kvsnap-...> | --root <dir>] [--snapshot-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		st, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		var rep snapshot.DiffReport
		if strings.TrimSpace(*after) != "" {
			rep, err = st.Diff(*before, *after, false)
		} else {
			rep, err = st.DiffLive(*before, *rootDir, snapshot.Limits{}, false)
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: diff snapshot: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rep)
		}
		fmt.Fprintf(ioCfg.Stdout, "Changed: %d (%s)\n", rep.ChangedCount, rep.CausalityNote)
		for _, e := range rep.Entries {
			fmt.Fprintf(ioCfg.Stdout, "  %-12s %s (recoverable=%v)\n", e.Change, e.RelPath, e.Recoverable)
		}
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown snapshot subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runRecovery(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil recovery <plan|inspect|preview|request-approval|apply|verify> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "plan":
		fs := flag.NewFlagSet("recovery plan", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		recDir := fs.String("recovery-dir", defaultRecoveryDir, "recovery store directory")
		snapID := fs.String("snapshot", "", "baseline snapshot id kvsnap-... (required)")
		rootDir := fs.String("root", "", "optional target root override")
		trDir := fs.String("trust-root-dir", "", "optional provenance trust-root directory to protect")
		var protectedDirs repeatedFlag
		fs.Var(&protectedDirs, "protected-dir", "additional protected directory refused as overlap")
		sessionID := fs.String("session", "", "optional session id")
		auditPath := fs.String("audit", "", "optional audit journal path")
		ttl := fs.Duration("ttl", recovery.DefaultPlanTTL, "recovery plan lifetime")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*snapID) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil recovery plan --snapshot <kvsnap-...> [--root <dir>] [--session <kvs-...>] [--snapshot-dir <dir>] [--recovery-dir <dir>] [--trust-root-dir <dir>] [--audit <path>] [--json]")
			return ExitUsageOrConfig
		}
		snaps, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		recs, err := recovery.Open(*recDir, snaps)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open recovery store: %v\n", err)
			return ExitRuntimeError
		}
		var j *audit.Journal
		if strings.TrimSpace(*auditPath) != "" {
			j, err = audit.OpenJournal(*auditPath, nil)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: open audit journal: %v\n", err)
				return ExitRuntimeError
			}
			defer func() { _ = j.Close() }()
		}
		allProt := append([]string(nil), protectedDirs...)
		if strings.TrimSpace(*trDir) != "" {
			allProt = append(allProt, *trDir)
		}
		plan, err := recs.CreatePlan(recovery.CreatePlanInput{
			SnapshotID:    *snapID,
			TargetRoot:    *rootDir,
			SessionID:     *sessionID,
			ProtectedDirs: allProt,
			TTL:           *ttl,
			AuditJournal:  j,
			Now:           time.Now().UTC(),
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: create recovery plan: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, plan)
		}
		fmt.Fprintf(ioCfg.Stdout, "Recovery plan %s digest=%s ops=%d recoverable=%d non_recoverable=%d\n",
			plan.PlanID, plan.PlanDigest, len(plan.Operations), plan.RecoverableCount, plan.NonRecoverableCount)
		return ExitOK

	case "inspect":
		fs := flag.NewFlagSet("recovery inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		recDir := fs.String("recovery-dir", defaultRecoveryDir, "recovery store directory")
		id := fs.String("id", "", "recovery plan id kvplan-... (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil recovery inspect --id <kvplan-...> [--snapshot-dir <dir>] [--recovery-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		snaps, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		recs, err := recovery.Open(*recDir, snaps)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open recovery store: %v\n", err)
			return ExitRuntimeError
		}
		plan, err := recs.InspectPlan(*id)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: inspect plan: %v\n", err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, plan)
		}
		fmt.Fprintf(ioCfg.Stdout, "Plan: %s Digest: %s Root: %s Ops: %d Expires: %s\n",
			plan.PlanID, plan.PlanDigest, plan.TargetRoot, len(plan.Operations), plan.ExpiresAtUTC)
		return ExitOK

	case "preview":
		fs := flag.NewFlagSet("recovery preview", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		recDir := fs.String("recovery-dir", defaultRecoveryDir, "recovery store directory")
		id := fs.String("id", "", "recovery plan id kvplan-... (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil recovery preview --id <kvplan-...> [--snapshot-dir <dir>] [--recovery-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		snaps, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		recs, err := recovery.Open(*recDir, snaps)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open recovery store: %v\n", err)
			return ExitRuntimeError
		}
		prev, err := recs.PreviewPlan(*id, snapshot.Limits{}, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: preview plan: %v\n", err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, prev)
			if !prev.Ready {
				return ExitPolicyDenied
			}
			return code
		}
		fmt.Fprintf(ioCfg.Stdout, "Ready: %v Expired: %v Conflicts: %d NonRecoverable: %d\n",
			prev.Ready, prev.Expired, len(prev.Conflicts), len(prev.NonRecoverable))
		for _, c := range prev.Conflicts {
			fmt.Fprintf(ioCfg.Stdout, "  CONFLICT %s: %s\n", c.RelPath, c.Reason)
		}
		if !prev.Ready {
			return ExitPolicyDenied
		}
		return ExitOK

	case "request-approval":
		fs := flag.NewFlagSet("recovery request-approval", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		recDir := fs.String("recovery-dir", defaultRecoveryDir, "recovery store directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		id := fs.String("id", "", "recovery plan id kvplan-... (required)")
		sessionID := fs.String("session", "", "DomainRecovery session id (required)")
		principal := fs.String("principal", "operator", "requesting principal")
		policyDigest := fs.String("policy-digest", "", "policy digest (required)")
		ttl := fs.Duration("ttl", 15*time.Minute, "approval request lifetime")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" || strings.TrimSpace(*sessionID) == "" || strings.TrimSpace(*policyDigest) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil recovery request-approval --id <kvplan-...> --session <kvs-...> --policy-digest <sha256> [--principal <name>] [--approval-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		snaps, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		recs, err := recovery.Open(*recDir, snaps)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open recovery store: %v\n", err)
			return ExitRuntimeError
		}
		plan, err := recs.InspectPlan(*id)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: inspect plan: %v\n", err)
			return ExitIntegrityFailed
		}
		as, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		req, err := as.CreateRequest(approval.CreateInput{
			Principal:      *principal,
			SessionID:      *sessionID,
			Domain:         identity.DomainRecovery,
			TargetSummary:  plan.TargetRoot,
			RequestedScope: identity.DomainRecovery + ":" + plan.PlanID,
			TTL:            *ttl,
			Action: capabilitytoken.ActionSpec{
				Domain:                  identity.DomainRecovery,
				SessionID:               *sessionID,
				PolicyDigest:            *policyDigest,
				RecoveryPlanID:          plan.PlanID,
				RecoveryPlanDigest:      plan.PlanDigest,
				TargetRoot:              plan.TargetRoot,
				SnapshotID:              plan.SnapshotID,
				ExpectedPostStateDigest: plan.ExpectedPostStateDigest,
			},
		}, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: create recovery approval: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, req)
		}
		fmt.Fprintf(ioCfg.Stdout, "Queued recovery approval %s for plan=%s\n", req.RequestID, plan.PlanID)
		return ExitOK

	case "apply":
		fs := flag.NewFlagSet("recovery apply", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		recDir := fs.String("recovery-dir", defaultRecoveryDir, "recovery store directory")
		idDir := fs.String("identity-dir", defaultIdentityDir, "keyring and session store directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "audit journal path")
		id := fs.String("id", "", "recovery plan id kvplan-... (required)")
		appID := fs.String("approval", "", "approved request id kva-... (required)")
		sessionID := fs.String("session", "", "DomainRecovery session id (required)")
		principal := fs.String("principal", "operator", "requesting principal")
		policyDigest := fs.String("policy-digest", "", "policy digest (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" || strings.TrimSpace(*appID) == "" || strings.TrimSpace(*sessionID) == "" || strings.TrimSpace(*policyDigest) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil recovery apply --id <kvplan-...> --approval <kva-...> --session <kvs-...> --policy-digest <sha256> [--identity-dir <dir>] [--approval-dir <dir>] [--audit <path>] [--json]")
			return ExitUsageOrConfig
		}
		snaps, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		recs, err := recovery.Open(*recDir, snaps)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open recovery store: %v\n", err)
			return ExitRuntimeError
		}
		kr, err := keyring.Open(*idDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		ss, err := identity.OpenSessionStore(filepath.Join(*idDir, "sessions"))
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open sessions: %v\n", err)
			return ExitRuntimeError
		}
		as, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approvals: %v\n", err)
			return ExitRuntimeError
		}
		j, err := audit.OpenJournal(*auditPath, nil)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open audit journal: %v\n", err)
			return ExitRuntimeError
		}
		defer func() { _ = j.Close() }()

		svc := authorization.NewService(kr, ss, as, j)
		svc.RequireSession = true
		res, err := recs.ApplyPlan(ctx, recovery.ApplyInput{
			PlanID:       *id,
			Principal:    *principal,
			SessionID:    *sessionID,
			PolicyDigest: *policyDigest,
			ApprovalID:   *appID,
			AuthService:  svc,
			Now:          time.Now().UTC(),
		})
		if *asJSON {
			if err != nil {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"result": res, "error": err.Error()})
				return ExitPolicyDenied
			}
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, res)
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: recovery apply: %v\n", err)
			return ExitPolicyDenied
		}
		fmt.Fprintf(ioCfg.Stdout, "Recovery %s applied (%d ops) state=%s verified=%v live_state_digest=%s\n",
			res.PlanID, res.AppliedCount, res.State, res.Verified, res.LiveStateDigest)
		return ExitOK

	case "verify":
		fs := flag.NewFlagSet("recovery verify", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		snapDir := fs.String("snapshot-dir", defaultSnapshotDir, "snapshot store directory")
		recDir := fs.String("recovery-dir", defaultRecoveryDir, "recovery store directory")
		id := fs.String("id", "", "recovery plan id kvplan-... (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil recovery verify --id <kvplan-...> [--snapshot-dir <dir>] [--recovery-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		snaps, err := snapshot.Open(*snapDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open snapshot store: %v\n", err)
			return ExitRuntimeError
		}
		recs, err := recovery.Open(*recDir, snaps)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open recovery store: %v\n", err)
			return ExitRuntimeError
		}
		liveDigest, err := recs.VerifyRecoveredState(*id, snapshot.Limits{})
		if *asJSON {
			_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
				"plan_id":           *id,
				"verified":          err == nil,
				"live_state_digest": liveDigest,
			})
			if err != nil {
				return ExitIntegrityFailed
			}
			return ExitOK
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: recovery verify: %v\n", err)
			return ExitIntegrityFailed
		}
		fmt.Fprintf(ioCfg.Stdout, "VERIFIED recovery state for %s (state_digest=%s)\n", *id, liveDigest)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown recovery subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}
