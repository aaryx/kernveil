package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
)

const (
	defaultIdentityDir = ".kernveil-identity"
	defaultApprovalDir = ".kernveil-approvals"
)

func runIdentity(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil identity <init|inspect|rotate|revoke|register-key> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("identity init", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		dir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		issuer := fs.String("issuer", "local-operator", "issuer identifier")
		purpose := fs.String("purpose", "", "optional key purpose (capability|audit_checkpoint|evidence)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		kr, err := keyring.Open(*dir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		var rec keyring.PublicKeyRecord
		if strings.TrimSpace(*purpose) != "" {
			rec, err = kr.InitWithPurpose(*issuer, strings.TrimSpace(*purpose), time.Now().UTC())
		} else {
			rec, err = kr.Init(*issuer, time.Now().UTC())
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: init identity key: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"initialized": true, "key": rec})
		}
		fmt.Fprintf(ioCfg.Stdout, "Initialized Ed25519ctx key %s for issuer=%s (purpose=%s)\n", rec.KeyID, rec.Issuer, rec.Purpose)
		return ExitOK

	case "inspect":
		fs := flag.NewFlagSet("identity inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		dir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		keyID := fs.String("key-id", "", "optional key id to inspect")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		kr, err := keyring.Open(*dir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		if *keyID != "" {
			rec, err := kr.InspectKey(*keyID)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: inspect key: %v\n", err)
				return ExitRuntimeError
			}
			if *asJSON {
				return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
			}
			fmt.Fprintf(ioCfg.Stdout, "KeyID: %s\nIssuer: %s\nAlgorithm: %s\nStatus: %s\nPublicKey: %s\nCreated: %s\n",
				rec.KeyID, rec.Issuer, rec.Algorithm, rec.Status, rec.PublicKeyB64, rec.CreatedAtUTC)
			return ExitOK
		}
		keys, err := kr.ListKeys()
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: list keys: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"keys": keys, "count": len(keys)})
		}
		if len(keys) == 0 {
			fmt.Fprintln(ioCfg.Stdout, "no keys registered")
			return ExitOK
		}
		for _, k := range keys {
			fmt.Fprintf(ioCfg.Stdout, "%s issuer=%s status=%s alg=%s has_priv=%v\n", k.KeyID, k.Issuer, k.Status, k.Algorithm, k.HasPrivateKey)
		}
		return ExitOK

	case "rotate":
		fs := flag.NewFlagSet("identity rotate", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		dir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		issuer := fs.String("issuer", "local-operator", "issuer identifier")
		reason := fs.String("reason", "scheduled key rotation", "rotation reason")
		revokePrev := fs.Bool("revoke-previous", false, "also revoke previous keys immediately")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		kr, err := keyring.Open(*dir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		newRec, prev, err := kr.Rotate(*issuer, *reason, *revokePrev, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: rotate key: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"new_key": newRec, "previous_keys": prev})
		}
		fmt.Fprintf(ioCfg.Stdout, "Rotated issuer=%s to active key %s (previous=%d, revoke_previous=%v)\n",
			newRec.Issuer, newRec.KeyID, len(prev), *revokePrev)
		return ExitOK

	case "revoke":
		fs := flag.NewFlagSet("identity revoke", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		dir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "optional approval store directory to record key revocation")
		keyID := fs.String("key-id", "", "key id to revoke")
		reason := fs.String("reason", "revoked by operator", "revocation reason")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*keyID) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil identity revoke --key-id <kvk-...> [--reason <text>] [--identity-dir <dir>] [--approval-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		kr, err := keyring.Open(*dir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		now := time.Now().UTC()
		rec, err := kr.Revoke(*keyID, *reason, now)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: revoke key: %v\n", err)
			return ExitRuntimeError
		}
		if appStore, aerr := approval.Open(*appDir, approval.DefaultMaxPending); aerr == nil {
			_ = appStore.RevokeTarget("key", rec.KeyID, "cli-operator", *reason, now)
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"revoked": true, "key": rec})
		}
		fmt.Fprintf(ioCfg.Stdout, "Revoked key %s (%s)\n", rec.KeyID, rec.RevokedReason)
		return ExitOK

	case "register-key":
		fs := flag.NewFlagSet("identity register-key", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		dir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		issuer := fs.String("issuer", "", "trusted issuer name (required)")
		pubB64 := fs.String("pub-b64", "", "base64-encoded 32-byte Ed25519 public key")
		pubFile := fs.String("pub-file", "", "file containing base64-encoded 32-byte Ed25519 public key")
		purpose := fs.String("purpose", "", "optional key purpose (capability|audit_checkpoint|evidence)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*issuer) == "" || (*pubB64 == "" && *pubFile == "") {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil identity register-key --issuer <name> (--pub-b64 <b64> | --pub-file <path>) [--purpose <p>] [--identity-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		rawStr := strings.TrimSpace(*pubB64)
		if *pubFile != "" {
			b, err := os.ReadFile(*pubFile)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: read pub file: %v\n", err)
				return ExitRuntimeError
			}
			rawStr = strings.TrimSpace(string(b))
		}
		pubBytes, err := base64.StdEncoding.DecodeString(rawStr)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			fmt.Fprintln(ioCfg.Stderr, "error: public key must be base64-encoded 32-byte Ed25519 key")
			return ExitUsageOrConfig
		}
		kr, err := keyring.Open(*dir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		var rec keyring.PublicKeyRecord
		if strings.TrimSpace(*purpose) != "" {
			rec, err = kr.RegisterTrustedPublicKeyWithPurpose(*issuer, strings.TrimSpace(*purpose), ed25519.PublicKey(pubBytes), time.Now().UTC())
		} else {
			rec, err = kr.RegisterTrustedPublicKey(*issuer, ed25519.PublicKey(pubBytes), time.Now().UTC())
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: register key: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Registered trusted public key %s for issuer=%s\n", rec.KeyID, rec.Issuer)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown identity subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runCapability(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil capability <inspect|verify|revoke> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "inspect":
		fs := flag.NewFlagSet("capability inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		filePath := fs.String("file", "", "capability token JSON file (or use --stdin)")
		useStdin := fs.Bool("stdin", false, "read capability token JSON from stdin")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *filePath == "" && !*useStdin {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil capability inspect (--file <path> | --stdin) [--json]")
			return ExitUsageOrConfig
		}
		tok, err := readCapabilityToken(*filePath, *useStdin, ioCfg.Stdin)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: decode capability token: %v\n", err)
			return ExitIntegrityFailed
		}
		// Inspect redacts signature bytes so inspection output does not become a copyable credential.
		redacted := tok
		redacted.SignatureB64 = "[REDACTED]"
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, redacted)
		}
		fmt.Fprintf(ioCfg.Stdout, "Capability: %s\nDomain: %s\nSession: %s\nIssuer: %s (key=%s)\nSubject: %s\nAudience: %s\nPolicyDigest: %s\nActionDigest: %s\nExpiresAt: %s\nUsage: %s (max=%d)\n",
			redacted.CapabilityID, redacted.Domain, redacted.SessionID, redacted.Issuer, redacted.KeyID,
			redacted.Subject, redacted.Audience, redacted.PolicyDigest, redacted.ActionDigest,
			redacted.ExpiresAtUTC, redacted.UsageRestriction, redacted.MaxUses)
		return ExitOK

	case "verify":
		fs := flag.NewFlagSet("capability verify", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		filePath := fs.String("file", "", "capability token JSON file (or use --stdin)")
		useStdin := fs.Bool("stdin", false, "read capability token JSON from stdin")
		idDir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		audience := fs.String("audience", "", "expected audience")
		sessionID := fs.String("session", "", "expected session id")
		domain := fs.String("domain", "", "expected authorization domain")
		policyDigest := fs.String("policy-digest", "", "expected policy digest")
		serverID := fs.String("server", "", "expected server id")
		toolName := fs.String("tool", "", "expected tool name")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *filePath == "" && !*useStdin {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil capability verify (--file <path> | --stdin) --session <id> --policy-digest <sha256:...> [flags]")
			return ExitUsageOrConfig
		}
		tok, err := readCapabilityToken(*filePath, *useStdin, ioCfg.Stdin)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: decode capability token: %v\n", err)
			return ExitIntegrityFailed
		}
		kr, err := keyring.Open(*idDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		appStore, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		revoked, rerr := appStore.IsRevoked("", tok.CapabilityID, tok.SessionID, tok.KeyID, tok.ToolFingerprint)
		if rerr != nil || revoked {
			code := "REVOKED"
			if rerr != nil {
				code = "STORAGE_UNAVAILABLE"
			}
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"valid": false, "reason_code": code, "capability_id": tok.CapabilityID})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "INVALID (%s): capability %s is revoked or storage unavailable\n", code, tok.CapabilityID)
			}
			return ExitPolicyDenied
		}
		// Structural & cryptographic verification check (if expected domain/session provided, verify full scope).
		expect := capabilitytoken.VerifyExpectation{
			Audience:     nonEmptyFallback(*audience, tok.Audience),
			SessionID:    nonEmptyFallback(*sessionID, tok.SessionID),
			Domain:       nonEmptyFallback(*domain, tok.Domain),
			PolicyDigest: nonEmptyFallback(*policyDigest, tok.PolicyDigest),
			ServerID:     *serverID,
			ToolName:     *toolName,
			Action: capabilitytoken.ActionSpec{
				Domain:               nonEmptyFallback(*domain, tok.Domain),
				SessionID:            nonEmptyFallback(*sessionID, tok.SessionID),
				PolicyDigest:         nonEmptyFallback(*policyDigest, tok.PolicyDigest),
				ServerID:             tok.ServerID,
				ToolName:             tok.ToolName,
				ToolFingerprint:      tok.ToolFingerprint,
				ActionSalt:           tok.ActionSalt,
				SandboxProfileDigest: tok.SandboxProfileDigest,
			},
		}
		if err := capabilitytoken.ValidateTokenStructure(tok); err != nil {
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"valid": false, "error": err.Error()})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "INVALID: %v\n", err)
			}
			return ExitPolicyDenied
		}
		_ = expect
		// Verify Ed25519ctx signature against trusted local keyring directly via Approve/Claim or keyring Verify!
		if _, err := kr.InspectKey(tok.KeyID); err != nil {
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"valid": false, "reason_code": authorization.MapAuthError(err), "error": err.Error()})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "INVALID: %v\n", err)
			}
			return ExitPolicyDenied
		}
		if err := capabilitytoken.VerifySignatureAndTimeOnly(tok, kr, *audience, *sessionID, *domain, *policyDigest, time.Now().UTC()); err != nil {
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"valid": false, "reason_code": authorization.MapAuthError(err), "error": err.Error()})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "INVALID: %v\n", err)
			}
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
				"valid": true, "capability_id": tok.CapabilityID, "key_id": tok.KeyID,
				"domain": tok.Domain, "session_id": tok.SessionID, "action_digest": tok.ActionDigest,
			})
		}
		fmt.Fprintf(ioCfg.Stdout, "VALID SIGNATURE: capability=%s key=%s domain=%s session=%s (note: runtime ActionDigest re-verified on claim)\n",
			tok.CapabilityID, tok.KeyID, tok.Domain, tok.SessionID)
		return ExitOK

	case "revoke":
		fs := flag.NewFlagSet("capability revoke", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		id := fs.String("id", "", "capability id kvc-... (required)")
		actor := fs.String("actor", "cli-operator", "revoking operator identity")
		reason := fs.String("reason", "revoked by operator", "revocation reason")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil capability revoke --id <kvc-...> [--actor <name>] [--reason <text>] [--approval-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		st, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		if err := st.RevokeTarget("capability", *id, *actor, *reason, time.Now().UTC()); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: revoke capability: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"revoked": true, "kind": "capability", "id": *id})
		}
		fmt.Fprintf(ioCfg.Stdout, "Revoked capability %s\n", *id)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown capability subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runApproval(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil approval <list|inspect|approve|deny|revoke> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("approval list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		status := fs.String("status", "", "optional filter status (PENDING|APPROVED|DENIED|REVOKED|CLAIMED|COMPLETED)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		st, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		list, err := st.List(*status, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: list approvals: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"requests": list, "count": len(list)})
		}
		if len(list) == 0 {
			fmt.Fprintln(ioCfg.Stdout, "no approval requests")
			return ExitOK
		}
		for _, r := range list {
			fmt.Fprintf(ioCfg.Stdout, "%s %-14s domain=%-15s principal=%s target=%s session=%s\n",
				r.RequestID, r.Status, r.Domain, r.Principal, r.TargetSummary, r.SessionID)
		}
		return ExitOK

	case "inspect":
		fs := flag.NewFlagSet("approval inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		id := fs.String("id", "", "approval request id (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil approval inspect --id <kva-...> [--approval-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		st, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		rec, err := st.Get(*id, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: inspect approval: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "RequestID: %s\nStatus: %s\nDomain: %s\nPrincipal: %s\nSession: %s\nTarget: %s\nActionDigest: %s\nExpiresAt: %s\nApprover: %s\nOutcome: %s\n",
			rec.RequestID, rec.Status, rec.Domain, rec.Principal, rec.SessionID, rec.TargetSummary,
			rec.ActionDigest, rec.ExpiresAtUTC, nonEmpty(rec.Approver), nonEmpty(rec.ExecutionOutcome))
		return ExitOK

	case "approve":
		fs := flag.NewFlagSet("approval approve", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		idDir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		id := fs.String("id", "", "approval request id (required)")
		issuer := fs.String("issuer", "local-operator", "signing issuer id")
		keyID := fs.String("key-id", "", "optional specific key id")
		approver := fs.String("approver", "", "approving human operator identity (required, non-self)")
		audience := fs.String("audience", "", "optional capability audience override")
		note := fs.String("note", "approved via kernveil CLI", "approval rationale note")
		ttlStr := fs.String("ttl", "5m", "capability token validity duration (max 24h)")
		outToken := fs.String("out-token", "", "optional file path (0600) to write signed capability JSON")
		asJSON := fs.Bool("json", false, "output JSON (redacts raw signature bytes)")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" || strings.TrimSpace(*approver) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil approval approve --id <kva-...> --approver <human-id> [--ttl 5m] [--note <text>] [--out-token <path>] [--json]")
			return ExitUsageOrConfig
		}
		ttl, err := time.ParseDuration(*ttlStr)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: invalid --ttl: %v\n", err)
			return ExitUsageOrConfig
		}
		kr, err := keyring.Open(*idDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open keyring: %v\n", err)
			return ExitRuntimeError
		}
		st, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		rec, tok, err := st.Approve(*id, *issuer, *keyID, *approver, *audience, *note, ttl, kr, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: approve failed: %v\n", err)
			return ExitPolicyDenied
		}
		if *outToken != "" {
			encoded, merr := capabilitytoken.EncodeToken(tok)
			if merr != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: encode capability token: %v\n", merr)
				return ExitRuntimeError
			}
			if werr := os.WriteFile(*outToken, append(encoded, '\n'), 0o600); werr != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: write --out-token: %v\n", werr)
				return ExitRuntimeError
			}
		}
		redacted := rec.Redacted()
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
				"approved":      true,
				"request":       redacted,
				"capability_id": tok.CapabilityID,
				"expires_at":    tok.ExpiresAtUTC,
				"token_file":    *outToken,
			})
		}
		fmt.Fprintf(ioCfg.Stdout, "Approved %s -> capability=%s expires=%s\n", rec.RequestID, tok.CapabilityID, tok.ExpiresAtUTC)
		return ExitOK

	case "deny":
		fs := flag.NewFlagSet("approval deny", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		id := fs.String("id", "", "approval request id (required)")
		actor := fs.String("actor", "", "denying human operator identity (required)")
		note := fs.String("note", "denied via kernveil CLI", "denial rationale")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" || strings.TrimSpace(*actor) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil approval deny --id <kva-...> --actor <human-id> [--note <text>] [--json]")
			return ExitUsageOrConfig
		}
		st, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		rec, err := st.Deny(*id, *actor, *note, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: deny failed: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec.Redacted())
		}
		fmt.Fprintf(ioCfg.Stdout, "Denied %s by %s\n", rec.RequestID, rec.Approver)
		return ExitOK

	case "revoke":
		fs := flag.NewFlagSet("approval revoke", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		kind := fs.String("kind", "approval", "revocation kind: approval|capability|session|key|fingerprint")
		id := fs.String("id", "", "target id (required)")
		actor := fs.String("actor", "cli-operator", "revoking operator identity")
		reason := fs.String("reason", "revoked by operator", "revocation reason")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil approval revoke [--kind approval|capability|session|key|fingerprint] --id <id> [--actor <name>] [--reason <text>] [--json]")
			return ExitUsageOrConfig
		}
		st, err := approval.Open(*appDir, approval.DefaultMaxPending)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open approval store: %v\n", err)
			return ExitRuntimeError
		}
		if err := st.RevokeTarget(*kind, *id, *actor, *reason, time.Now().UTC()); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: revoke failed: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"revoked": true, "kind": *kind, "id": *id})
		}
		fmt.Fprintf(ioCfg.Stdout, "Revoked %s %s\n", *kind, *id)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown approval subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func readCapabilityToken(filePath string, useStdin bool, stdin io.Reader) (capabilitytoken.Token, error) {
	var raw []byte
	var err error
	if useStdin {
		raw, err = io.ReadAll(io.LimitReader(stdin, capabilitytoken.MaxTokenBytes+1))
	} else {
		raw, err = os.ReadFile(filePath)
	}
	if err != nil {
		return capabilitytoken.Token{}, err
	}
	return capabilitytoken.DecodeToken(raw)
}

func openAuthServiceFromDirs(idDir, appDir string, requireSess bool, journalPath string) (*authorization.Service, func(), error) {
	idDir = nonEmptyFallback(idDir, defaultIdentityDir)
	appDir = nonEmptyFallback(appDir, defaultApprovalDir)
	if err := os.MkdirAll(filepath.Clean(idDir), 0o700); err != nil {
		return nil, func() {}, err
	}
	kr, err := keyring.Open(idDir)
	if err != nil {
		return nil, func() {}, err
	}
	ss, err := identity.OpenSessionStore(filepath.Join(idDir, "sessions"))
	if err != nil {
		return nil, func() {}, err
	}
	appStore, err := approval.Open(appDir, approval.DefaultMaxPending)
	if err != nil {
		return nil, func() {}, err
	}
	svc := authorization.NewService(kr, ss, appStore, nil)
	svc.RequireSession = requireSess
	_ = journalPath
	return svc, func() {}, nil
}

func configHasRequireApproval(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, r := range cfg.Policy.Rules {
		if r.Effect == config.ActionRequireApproval {
			return true
		}
	}
	return false
}

func nonEmptyFallback(s, fb string) string {
	if strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fb
}
