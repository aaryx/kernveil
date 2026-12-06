package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
	"github.com/aaryx/kernveil/internal/sandbox"
)

// runSandbox dispatches the sandbox diagnostics and profile commands.
func runSandbox(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil sandbox <doctor|validate|explain|init> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "doctor":
		return runSandboxDoctor(args[1:], ioCfg)
	case "validate":
		return runSandboxValidate(args[1:], ioCfg)
	case "explain":
		return runSandboxExplain(args[1:], ioCfg)
	case "init":
		return runSandboxInit(args[1:], ioCfg)
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown sandbox subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runSandboxDoctor(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("sandbox doctor", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	caps := sandbox.DetectCapabilities()
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, caps)
	}
	fmt.Fprintf(ioCfg.Stdout, "%s\n", caps.Describe())
	if caps.KernelRelease != "" {
		fmt.Fprintf(ioCfg.Stdout, "Kernel: %s\n", caps.KernelRelease)
	}
	if caps.Distro != "" {
		fmt.Fprintf(ioCfg.Stdout, "Distro: %s (WSL=%v)\n", caps.Distro, caps.WSL)
	}
	fmt.Fprintf(ioCfg.Stdout, "Landlock: ABI %d\nSeccomp: %v\nNoNewPrivs: %v\nUserNS: %v\nPIDNS: %v\nMountNS: %v\nNetNS: %v\nCgroupV2: %v (delegated=%v, not used for enforcement)\n",
		caps.LandlockABI, caps.SeccompOK, caps.NoNewPrivsOK, caps.UserNamespaces, caps.PIDNamespaces,
		caps.MountNamespaces, caps.NetworkNamespaces, caps.CgroupV2, caps.CgroupDelegated)
	if len(caps.Missing) > 0 {
		fmt.Fprintf(ioCfg.Stdout, "Missing mandatory controls: %s\n", strings.Join(caps.Missing, ", "))
	}
	fmt.Fprintf(ioCfg.Stdout, "Note: %s\n", caps.Note)
	if !caps.Supported() {
		return ExitUsageOrConfig
	}
	return ExitOK
}

func readProfile(path string) (sandbox.Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return sandbox.Profile{}, err
	}
	return sandbox.Decode(data)
}

func runSandboxValidate(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("sandbox validate", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	profilePath := fs.String("profile", "", "path to sandbox profile JSON")
	auditPath := fs.String("audit", "", "optional audit journal path to check against write/read roots")
	stateDir := fs.String("state-dir", "", "optional session state directory to check against write/read roots")
	idDir := fs.String("identity-dir", "", "optional identity/keyring directory to check against write/read roots")
	appDir := fs.String("approval-dir", "", "optional approval store directory to check against write/read roots")
	structuralOnly := fs.Bool("structural-only", false, "skip supervisor host-context administrative checks")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *profilePath == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil sandbox validate --profile <profile.json> [--audit <path>] [--state-dir <dir>] [--identity-dir <dir>] [--approval-dir <dir>] [--structural-only] [--json]")
		return ExitUsageOrConfig
	}
	p, err := readProfile(*profilePath)
	if err == nil && !*structuralOnly {
		hc := sandbox.ResolveHostContext(*auditPath, *stateDir, nil, nil, nil, nil).WithAuthStores(*idDir, *appDir)
		err = sandbox.ValidateHostContext(p, hc)
	}
	if err != nil {
		if *asJSON {
			_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"valid": false, "error": err.Error()})
		} else {
			fmt.Fprintf(ioCfg.Stderr, "INVALID: %v\n", err)
		}
		return ExitUsageOrConfig
	}
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
			"valid": true, "name": p.Name, "mode": p.Mode, "network": p.Network,
			"profile_digest": p.Digest(), "required_controls": p.RequiredControls,
			"read_roots": p.ReadRoots, "write_roots": p.WriteRoots, "exec_roots": p.ExecRoots,
		})
	}
	fmt.Fprintf(ioCfg.Stdout, "VALID: profile=%s mode=%s network=%s digest=%s\n", p.Name, p.Mode, p.Network, p.Digest())
	return ExitOK
}

func runSandboxExplain(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("sandbox explain", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	profilePath := fs.String("profile", "", "path to sandbox profile JSON")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *profilePath == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil sandbox explain --profile <profile.json> [--json]")
		return ExitUsageOrConfig
	}
	p, err := readProfile(*profilePath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "INVALID: %v\n", err)
		return ExitUsageOrConfig
	}
	caps := sandbox.DetectCapabilities()
	controls := make([]map[string]any, 0, len(p.RequiredControls))
	for _, c := range p.RequiredControls {
		controls = append(controls, map[string]any{"control": c, "available": caps.Supported(), "mechanism": controlMechanism(c)})
	}
	report := map[string]any{
		"profile": p.Name, "mode": p.Mode, "profile_digest": p.Digest(),
		"network": p.Network, "read_roots": p.ReadRoots, "write_roots": p.WriteRoots,
		"read_files": p.ReadFiles, "write_files": p.WriteFiles, "exec_roots": p.ExecRoots,
		"allowed_executables": p.AllowedExecutables, "env_allowlist": p.EnvAllowlist,
		"timeout_seconds": p.TimeoutSeconds, "limits": p.Limits,
		"controls": controls, "platform_supported": caps.Supported(),
	}
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
	}
	fmt.Fprintf(ioCfg.Stdout, "Profile: %s (mode=%s)\nDigest: %s\nNetwork: %s\n", p.Name, p.Mode, p.Digest(), p.Network)
	fmt.Fprintf(ioCfg.Stdout, "Read roots:  %s\nWrite roots: %s\nExec roots:  %s\n", strings.Join(p.ReadRoots, ", "), strings.Join(p.WriteRoots, ", "), strings.Join(p.ExecRoots, ", "))
	fmt.Fprintf(ioCfg.Stdout, "Allowed executables: %s\nEnvironment allowlist: %s\n", strings.Join(p.AllowedExecutables, ", "), strings.Join(p.EnvAllowlist, ", "))
	fmt.Fprintln(ioCfg.Stdout, "Enforced controls:")
	for _, c := range controls {
		fmt.Fprintf(ioCfg.Stdout, "  - %-22s %s\n", c["control"], c["mechanism"])
	}
	if !caps.Supported() {
		fmt.Fprintf(ioCfg.Stdout, "Platform: CONFINED NOT AVAILABLE (%s)\n", strings.Join(caps.Missing, ", "))
	} else {
		fmt.Fprintf(ioCfg.Stdout, "Platform: CONFINED available on %s/%s (landlock ABI %d)\n", caps.GOOS, caps.GOARCH, caps.LandlockABI)
	}
	return ExitOK
}

func controlMechanism(control string) string {
	switch control {
	case sandbox.ControlLandlockFS:
		return "Linux Landlock LSM ruleset (kernel inode access control, inherited across exec)"
	case sandbox.ControlNetworkNS:
		return "CLONE_NEWNET network namespace (only loopback, left down; no route, no DNS)"
	case sandbox.ControlPIDNS:
		return "CLONE_NEWPID pid namespace (workload is namespace init; host pids invisible)"
	case sandbox.ControlMountNS:
		return "CLONE_NEWNS mount namespace (private propagation)"
	case sandbox.ControlIPCNS:
		return "CLONE_NEWIPC ipc namespace (SysV/POSIX ipc isolated)"
	case sandbox.ControlUTSNS:
		return "CLONE_NEWUTS uts namespace (hostname isolated)"
	case sandbox.ControlUserNS:
		return "CLONE_NEWUSER user namespace (workload uid mapped to one unprivileged host uid)"
	case sandbox.ControlNoNewPrivs:
		return "prctl(PR_SET_NO_NEW_PRIVS) (blocks setuid/file-capability escalation)"
	case sandbox.ControlSeccompFilter:
		return "seccomp-BPF denylist v1 (documented syscalls return EPERM; defence in depth)"
	case sandbox.ControlRlimits:
		return "RLIMIT_* on the confined process (verified after set)"
	case sandbox.ControlCapabilityDrop:
		return "non-zero workload uid in a new user namespace (CapEff must be 0, verified by supervisor)"
	case sandbox.ControlEnvironmentPol:
		return "explicit environment allowlist (ambient host environment never inherited)"
	case sandbox.ControlPreDispatchAudt:
		return "durable hash-chained audit append before any dispatch"
	default:
		return "unknown control"
	}
}

func runSandboxInit(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("sandbox init", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	workspace := fs.String("workspace", "", "workspace directory to make readable")
	name := fs.String("name", "strict-offline", "profile name")
	output := fs.String("output", "sandbox-profile.json", "output profile path")
	timeout := fs.Int("timeout", 300, "execution timeout seconds")
	force := fs.Bool("force", false, "overwrite an existing profile")
	var writable, executables stringList
	fs.Var(&writable, "writable", "writable subdirectory of the workspace (repeatable)")
	fs.Var(&executables, "executable", "exact executable path to authorize (repeatable)")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *workspace == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil sandbox init --workspace <dir> [--writable <subdir>] [--executable <path>] [--output <file>]")
		return ExitUsageOrConfig
	}
	if !*force {
		if _, err := os.Stat(*output); err == nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %s already exists (use --force to overwrite)\n", *output)
			return ExitUsageOrConfig
		}
	}
	p, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Name: *name, Workspace: *workspace, Writable: writable, Executable: executables, Timeout: *timeout,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	data, err := sandbox.EncodeProfile(p)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: encode profile: %v\n", err)
		return ExitRuntimeError
	}
	if err := os.WriteFile(*output, data, 0o600); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: write %s: %v\n", *output, err)
		return ExitRuntimeError
	}
	fmt.Fprintf(ioCfg.Stdout, "Created strict profile %s (%s)\n", *output, p.Digest())
	if len(p.AllowedExecutables) == 0 {
		fmt.Fprintln(ioCfg.Stderr, "warning: no executables authorized; add --executable or edit the profile before running")
	}
	return ExitOK
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("empty value")
	}
	*s = append(*s, v)
	return nil
}

// runRun implements `kernveil run`, the standalone confined execution interface.
func runRun(ctx context.Context, args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	profilePath := fs.String("profile", "", "sandbox profile JSON (required)")
	auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "audit journal path")
	stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory")
	idDir := fs.String("identity-dir", defaultIdentityDir, "keyring and cryptographic session store directory")
	appDir := fs.String("approval-dir", defaultApprovalDir, "approval request and revocation store directory")
	sessionID := fs.String("session-id", "", "optional cryptographic kvs-* session id")
	approvalID := fs.String("approval-id", "", "optional human approval kva-* request id")
	requireApp := fs.Bool("require-approval", false, "require verified single-use human approval before launch")
	principal := fs.String("principal", "confined-operator", "authenticated execution principal")
	timeout := fs.Int("timeout", 0, "override profile timeout seconds")
	asJSON := fs.Bool("json", false, "output the result JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	argv := fs.Args()
	if len(argv) > 0 && argv[0] == "--" {
		argv = argv[1:]
	}
	if *profilePath == "" || len(argv) == 0 {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil run --profile <profile.json> [--audit <path>] [--state-dir <dir>] [--identity-dir <dir>] [--approval-dir <dir>] [--require-approval] [--approval-id <id>] -- <executable> [args...]")
		return ExitUsageOrConfig
	}
	p, err := readProfile(*profilePath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	if *timeout > 0 {
		p.TimeoutSeconds = *timeout
		if err := p.Validate(); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
	}
	if err := sandbox.CheckSupported(); err != nil {
		if *asJSON {
			_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
				"schema_version": 1, "state": sandbox.StateFailed,
				"reason_code": sandbox.ReasonUnsupportedPlatform,
				"detail":      err.Error(),
			})
		} else {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		}
		return ExitUsageOrConfig
	}

	hc := sandbox.ResolveHostContext(*auditPath, *stateDir, nil, nil, nil, []string{filepath.Dir(*auditPath)}).
		WithAuthStores(*idDir, *appDir)
	if verr := sandbox.ValidateHostContext(p, hc); verr != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: sandbox profile rejected: %v\n", verr)
		return ExitPolicyDenied
	}

	var runAuthReceipt approval.ClaimReceipt
	var runJournal *audit.Journal
	if *requireApp || *sessionID != "" || *approvalID != "" {
		j, jerr := audit.OpenJournal(*auditPath, nil)
		if jerr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open audit journal: %v\n", jerr)
			return ExitRuntimeError
		}
		defer func() { _ = j.Close() }()
		runJournal = j

		svc, cleanAuth, aerr := openAuthServiceFromDirs(*idDir, *appDir, *sessionID != "", *auditPath)
		if aerr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open authorization stores: %v\n", aerr)
			return ExitRuntimeError
		}
		defer cleanAuth()
		svc.Audit = j
		profDigest := p.Digest()
		polDigest := "sha256:profile-" + strings.TrimPrefix(profDigest, "sha256:")
		sessVal := nonEmptyFallback(*sessionID, "cli-run-"+p.Name)
		dec, derr := svc.AuthorizeAction(ctx, authorization.ActionRequest{
			Domain:               identity.DomainConfinedExec,
			Principal:            *principal,
			SessionID:            sessVal,
			Audience:             "kernveil-sandbox",
			ActionCategory:       "confined_exec",
			TargetSummary:        argv[0],
			SandboxProfileDigest: profDigest,
			PolicyDigest:         polDigest,
			Mode:                 config.ModeConfined,
			Action: capabilitytoken.ActionSpec{
				Domain:               identity.DomainConfinedExec,
				SessionID:            sessVal,
				PolicyDigest:         polDigest,
				Executable:           argv[0],
				ExecArgs:             argv[1:],
				WorkingDir:           p.WorkDir,
				Env:                  p.EnvAllowlist,
				SandboxProfileDigest: profDigest,
			},
			ConfinementSummary: profDigest,
			RequireApproval:    *requireApp || *approvalID != "",
			ApprovalID:         *approvalID,
		})
		if derr != nil || !dec.Authorized {
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
					"authorized": false, "reason_code": dec.ReasonCode,
					"approval_id": dec.ApprovalID, "explanation": dec.Explanation,
				})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "error: %s: %s (approval_id=%s)\n", dec.ReasonCode, dec.Explanation, dec.ApprovalID)
			}
			return ExitPolicyDenied
		}
		runAuthReceipt = dec.Receipt
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(p.TimeoutSeconds)*time.Second)
	defer cancel()

	res := sandbox.Launch(runCtx, sandbox.Request{
		Profile:       p,
		Executable:    argv[0],
		Args:          argv[1:],
		HostEnviron:   ioCfg.Environ,
		AuditPath:     *auditPath,
		AuditJournal:  runJournal,
		StateDir:      *stateDir,
		ProtectedDirs: []string{filepath.Dir(*auditPath)},
		HostContext:   &hc,
	})
	if runAuthReceipt.CapabilityID != "" {
		svc, cleanAuth, _ := openAuthServiceFromDirs(*idDir, *appDir, false, *auditPath)
		if svc != nil {
			defer cleanAuth()
			status := approval.StatusCompleted
			if !res.Confined || res.ReasonCode == sandbox.ReasonTimedOut || res.ReasonCode == sandbox.ReasonCanceled {
				status = approval.StatusOutcomeUnknown
			} else if res.ExitCode != 0 {
				status = approval.StatusFailed
			}
			_ = svc.RecordOutcome(runAuthReceipt, status, res.ReasonCode)
		}
	}

	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, res)
		if code != ExitOK {
			return code
		}
	}
	if !res.Confined {
		// Never report a workload exit code for a run that was not confined.
		if !*asJSON {
			fmt.Fprintf(ioCfg.Stderr, "error: %s: %s\n", res.ReasonCode, res.Detail)
		}
		switch res.ReasonCode {
		case sandbox.ReasonDeniedProfile, sandbox.ReasonDeniedExecutable, sandbox.ReasonDeniedAudit, sandbox.ReasonDeniedProtectedPath:
			return ExitPolicyDenied
		case sandbox.ReasonUnsupportedPlatform:
			return ExitUsageOrConfig
		default:
			return ExitIntegrityFailed
		}
	}
	if !*asJSON {
		fmt.Fprintf(ioCfg.Stdout, "confined session %s: state=%s exit=%d signal=%s left_after=%d\n",
			res.SessionID, res.State, res.ExitCode, nonEmpty(res.Signal), res.Leftover)
	}
	if res.ReasonCode == sandbox.ReasonTimedOut || res.ReasonCode == sandbox.ReasonCanceled || res.ReasonCode == sandbox.ReasonCleanupIncomplete {
		return ExitRuntimeError
	}
	if res.ExitCode < 0 {
		return ExitRuntimeError
	}
	if res.ExitCode > 255 {
		return ExitRuntimeError
	}
	return res.ExitCode
}

func nonEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// runSession dispatches sandbox and cryptographic session inspection/management commands.
func runSession(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil session <list|inspect|create|stop|revoke> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("session create", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		idDir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		principal := fs.String("principal", "local-agent", "session principal name")
		issuer := fs.String("issuer", "local-operator", "signing issuer name")
		domain := fs.String("domain", identity.DomainMCP, "domain: mcp_tool_call|installer_apply|confined_exec")
		mode := fs.String("mode", config.ModeGateway, "execution mode")
		polDigest := fs.String("policy-digest", "sha256:default", "bound policy digest")
		ttlStr := fs.String("ttl", "30m", "session lifetime")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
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
		ss, err := identity.OpenSessionStore(filepath.Join(*idDir, "sessions"))
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open session store: %v\n", err)
			return ExitRuntimeError
		}
		rec, err := ss.CreateSession(identity.SessionIdentity{
			Principal:    *principal,
			Issuer:       *issuer,
			Mode:         *mode,
			Domain:       *domain,
			PolicyDigest: *polDigest,
		}, ttl, kr, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: create session: %v\n", err)
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Created session %s domain=%s principal=%s authenticated=%v expires=%s\n",
			rec.SessionID, rec.Domain, rec.Principal, rec.Authenticated, rec.ExpiresAtUTC)
		return ExitOK

	case "revoke":
		fs := flag.NewFlagSet("session revoke", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		idDir := fs.String("identity-dir", defaultIdentityDir, "identity & keyring storage directory")
		appDir := fs.String("approval-dir", defaultApprovalDir, "approval store directory")
		id := fs.String("id", "", "cryptographic session id kvs-... (required)")
		actor := fs.String("actor", "cli-operator", "revoking actor")
		reason := fs.String("reason", "revoked by operator", "revocation reason")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if strings.TrimSpace(*id) == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil session revoke --id <kvs-...> [--identity-dir <dir>] [--approval-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		ss, err := identity.OpenSessionStore(filepath.Join(*idDir, "sessions"))
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open session store: %v\n", err)
			return ExitRuntimeError
		}
		now := time.Now().UTC()
		rec, err := ss.Transition(*id, identity.SessionRevoked, *reason, now)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: revoke session: %v\n", err)
			return ExitPolicyDenied
		}
		if appStore, aerr := approval.Open(*appDir, approval.DefaultMaxPending); aerr == nil {
			_ = appStore.RevokeTarget("session", *id, *actor, *reason, now)
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Revoked session %s (state=%s)\n", rec.SessionID, rec.State)
		return ExitOK

	case "list":
		fs := flag.NewFlagSet("session list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		recs, err := sandbox.ListSessions(*stateDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"sessions": recs, "count": len(recs)})
		}
		if len(recs) == 0 {
			fmt.Fprintln(ioCfg.Stdout, "no recorded sessions")
			return ExitOK
		}
		for _, r := range recs {
			fmt.Fprintf(ioCfg.Stdout, "%s %s %-18s profile=%s exit=%d cleanup=%v\n",
				r.SessionID, r.CreatedUTC, r.State, r.ProfileName, r.ExitCode, r.CleanupOK)
		}
		return ExitOK

	case "inspect":
		fs := flag.NewFlagSet("session inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory")
		id := fs.String("id", "", "session id")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *id == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil session inspect --id <session> [--state-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		rec, err := sandbox.LoadSession(*stateDir, *id)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Session: %s\nState: %s\nReason: %s\nProfile: %s (%s)\nExecutable: %s\nExit: %d signal=%s\nConfined: %v Started: %v\nLeftover processes: %d\nCleanup complete: %v\n",
			rec.SessionID, rec.State, rec.ReasonCode, rec.ProfileName, rec.ProfileDigest, rec.Executable,
			rec.ExitCode, nonEmpty(""), rec.Confined, rec.Started, rec.Leftover, rec.CleanupOK)
		if len(rec.BoundaryEvidence) > 0 {
			fmt.Fprintf(ioCfg.Stdout, "Boundary evidence: %s\n", string(rec.BoundaryEvidence))
		}
		return ExitOK

	case "stop":
		fs := flag.NewFlagSet("session stop", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory")
		id := fs.String("id", "", "session id")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *id == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil session stop --id <session> [--state-dir <dir>] [--json]")
			return ExitUsageOrConfig
		}
		rec, err := sandbox.StopSession(*stateDir, *id)
		if err != nil {
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"stopped": false, "error": err.Error()})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			}
			return ExitPolicyDenied
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"stopped": true, "session": rec})
		}
		fmt.Fprintf(ioCfg.Stdout, "stopped %s (state=%s)\n", rec.SessionID, rec.State)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown session subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

var (
	_ = json.Marshal
	_ = sort.Strings
)
