// Package cli implements the KERNVEIL command-line interface with deterministic exit codes
// and strict stdout/stderr separation.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/buildinfo"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/gateway"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/registry"
	"github.com/aaryx/kernveil/internal/runtimeexec"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/supplychain"
)

// Version reflects the compiled binary version (overrideable at link time via internal/buildinfo).
var Version = buildinfo.Current().Version

const (
	ExitOK              = 0
	ExitRuntimeError    = 1
	ExitUsageOrConfig   = 2
	ExitPolicyDenied    = 3
	ExitIntegrityFailed = 4
)

// IO binds standard streams and environment for testable CLI execution.
type IO struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Environ []string
}

// Run executes a KERNVEIL CLI invocation and returns a deterministic exit code.
func Run(ctx context.Context, args []string, ioCfg IO) int {
	if ioCfg.Stdin == nil {
		ioCfg.Stdin = os.Stdin
	}
	if ioCfg.Stdout == nil {
		ioCfg.Stdout = os.Stdout
	}
	if ioCfg.Stderr == nil {
		ioCfg.Stderr = os.Stderr
	}

	if len(args) == 0 {
		printUsage(ioCfg.Stderr)
		return ExitUsageOrConfig
	}

	if isHelpToken(args[0]) {
		printUsage(ioCfg.Stdout)
		return ExitOK
	}
	switch args[0] {
	case "version":
		return runVersion(args[1:], ioCfg)
	case "doctor":
		return runDoctor(args[1:], ioCfg)
	case "init":
		return runInit(args[1:], ioCfg)
	case "proxy":
		return runProxy(ctx, args[1:], ioCfg)
	case "sandbox":
		return runSandbox(args[1:], ioCfg)
	case "run":
		return runRun(ctx, args[1:], ioCfg)
	case "session":
		return runSession(args[1:], ioCfg)
	case "policy":
		return runPolicy(args[1:], ioCfg)
	case "package":
		return runPackage(ctx, args[1:], ioCfg)
	case "dependency":
		return runDependency(ctx, args[1:], ioCfg)
	case "artifact":
		return runArtifact(ctx, args[1:], ioCfg)
	case "provenance":
		return runProvenance(ctx, args[1:], ioCfg)
	case "install":
		return runInstall(ctx, args[1:], ioCfg)
	case "sbom":
		return runSBOM(args[1:], ioCfg)
	case "cache":
		return runCache(args[1:], ioCfg)
	case "audit":
		return runAudit(args[1:], ioCfg)
	case "incident":
		return runIncident(args[1:], ioCfg)
	case "evidence":
		return runEvidence(args[1:], ioCfg)
	case "snapshot":
		return runSnapshot(args[1:], ioCfg)
	case "recovery":
		return runRecovery(ctx, args[1:], ioCfg)
	case "tools":
		return runTools(ctx, args[1:], ioCfg)
	case "trust":
		return runTrust(args[1:], ioCfg)
	case "identity":
		return runIdentity(args[1:], ioCfg)
	case "capability":
		return runCapability(args[1:], ioCfg)
	case "approval":
		return runApproval(args[1:], ioCfg)
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown command %q\n", args[0])
		printUsage(ioCfg.Stderr)
		return ExitUsageOrConfig
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `KERNVEIL — Zero-Trust Runtime Security for Autonomous AI Agents

Usage:
  kernveil <command> [flags]

Commands:
  version            Show KERNVEIL build, Go, platform, and supported mode info
  doctor             Check host capabilities, enforcement modes, and optional config
  init               Generate a default-deny starter kernveil.json configuration
  proxy              Run stdio MCP security gateway mediating an upstream server (--profile for CONFINED)
  run                Launch one command inside a verified kernel sandbox (CONFINED)
  identity           Manage cryptographic Ed25519ctx keyring and issuer keys (init|inspect|rotate|revoke|register-key)
  capability         Inspect, verify, or revoke scoped capability credentials (inspect|verify|revoke)
  approval           Manage human approval requests (list|inspect|approve|deny|revoke)
  sandbox doctor     Measure kernel enforcement capabilities on this host
  sandbox validate   Strictly validate a sandbox profile
  sandbox explain    Explain every enforced control of a sandbox profile
  sandbox init       Generate an explicit strict-offline sandbox profile
  session            Manage sandbox and cryptographic sessions (list|inspect|create|stop|revoke)
  policy validate    Strictly validate a kernveil.json configuration file
  policy explain     Explain deterministic authorization for a simulated tool call
  policy simulate    Non-executing policy simulation with trust and fingerprint context
  package check      Verify PyPI or npm package metadata without installing code
  package inspect    Inspect exact registry artifacts and declared dependencies
  package verify     Deterministic supply-chain policy verification (non-installing)
  package explain    Verify with per-requirement failure detail
  dependency scan    Evaluate a supported lockfile against supply-chain policy
  dependency graph   Print the bounded dependency graph and its digest
  artifact verify    Verify a local artifact against exact digests (streaming)
  artifact store     Verify and store an artifact at its content address
  provenance verify  Verify a trusted-key signed attestation (fail-closed)
  install plan       Create an immutable, digest-bound installation plan
  install verify     Verify plan integrity, expiry and policy binding
  install apply      Mediate an installer from a verified plan (requires --confirm; --profile for CONFINED)
  sbom export        Export a CycloneDX 1.5 resolved-inventory SBOM
  cache status       Show metadata cache size and bounds
  cache verify       Verify cache record integrity
  tools list         Discover and display the bounded tool catalog (read-only)
  tools inspect      Inspect one discovered tool, its fingerprint, and trust state
  tools fingerprint  Compute a versioned fingerprint for a tool manifest file
  trust list         List explicit tool trust records
  trust enroll       Explicitly trust one tool definition fingerprint
  trust revoke       Withdraw trust for one tool
  audit list               Display recent records from a local audit journal
  audit verify             Verify SHA-256 hash-chain integrity of an audit journal
  audit search             Search verified audit records with bounded filters
  audit rotate             Archive current audit segment with continuation linking
  audit checkpoint         Create or verify purpose-bound Ed25519ctx checkpoints
  incident                 Reconstruct correlated forensic timelines (inspect|timeline)
  evidence                 Export, inspect, or offline-verify signed bundles (export|inspect|verify)
  snapshot                 Capture, inspect, verify, or diff bounded workspace snapshots
  recovery                 Plan, preview, approve, apply, or verify bounded recovery plans

Exit Codes:
  0  Success
  1  Runtime or I/O error (including sandbox timeout/cancel/cleanup failure)
  2  CLI usage or configuration validation error (including unsupported CONFINED platform)
  3  Policy denial (supply-chain or sandbox authorization)
  4  Integrity failure (audit integrity, confinement setup or attestation failure)

kernveil run returns the confined workload exit code after a successful confined launch;
before that point it returns the KERNVEIL codes above. Use --json and read reason_code when
the distinction matters.`)
}

func isHelpToken(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "help"
}

func handleGroupArgs(args []string, ioCfg IO, usage string) (int, bool) {
	if len(args) == 0 {
		fmt.Fprintln(ioCfg.Stderr, usage)
		return ExitUsageOrConfig, false
	}
	if isHelpToken(args[0]) {
		fmt.Fprintln(ioCfg.Stdout, usage)
		return ExitOK, false
	}
	return ExitOK, true
}

func parseFlagSet(fs *flag.FlagSet, args []string, ioCfg IO) (int, bool) {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	err := fs.Parse(args)
	if err == nil {
		return ExitOK, true
	}
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.Copy(ioCfg.Stdout, &buf)
		return ExitOK, false
	}
	_, _ = io.Copy(ioCfg.Stderr, &buf)
	return ExitUsageOrConfig, false
}

func runVersion(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	caps := sandbox.DetectCapabilities()
	implemented := []string{config.ModeGateway, config.ModeMonitor}
	var unsupported []string
	if caps.Supported() {
		implemented = append(implemented, config.ModeConfined)
	} else {
		unsupported = append(unsupported, config.ModeConfined+" (no verified kernel enforcement backend)")
	}
	bi := buildinfo.Current()
	info := map[string]any{
		"schema_version":     1,
		"version":            bi.Version,
		"commit":             bi.Commit,
		"channel":            bi.Channel,
		"build_status":       bi.BuildStatus,
		"module_path":        bi.ModulePath,
		"go_version":         bi.GoVersion,
		"goos":               bi.GOOS,
		"goarch":             bi.GOARCH,
		"implemented_modes":  implemented,
		"unsupported_modes":  unsupported,
		"confined_supported": caps.Supported(),
		"landlock_abi":       caps.LandlockABI,
		"runtime_ai_ml_deps": false,
	}
	if bi.BuildTimestamp != "" {
		info["build_timestamp"] = bi.BuildTimestamp
	}
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, info)
	}
	confined := "NOT AVAILABLE on this platform (no silent downgrade)"
	if caps.Supported() {
		confined = fmt.Sprintf("available (landlock ABI %d, namespaces, seccomp)", caps.LandlockABI)
	}
	fmt.Fprintf(ioCfg.Stdout, "kernveil %s (commit=%s channel=%s status=%s %s %s/%s)\nimplemented modes: GATEWAY (default), MONITOR (non-blocking)\nCONFINED mode: %s\n",
		bi.Version, bi.Commit, bi.Channel, bi.BuildStatus, bi.GoVersion, bi.GOOS, bi.GOARCH, confined)
	return ExitOK
}

func runDoctor(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	cfgPath := fs.String("config", "", "optional config file to validate")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}

	bi := buildinfo.Current()
	caps := sandbox.DetectCapabilities()
	osIsolationAvailable := caps.Supported()
	osIsolationNote := caps.Note
	if osIsolationAvailable {
		osIsolationNote = fmt.Sprintf("CONFINED mode available: landlock ABI %d, seccomp, user/pid/mnt/net/ipc/uts namespaces, network disabled by namespace.", caps.LandlockABI)
	} else {
		osIsolationNote = "CONFINED mode unavailable: " + strings.Join(caps.Missing, ", ") + "; requests fail closed (no downgrade)."
	}

	cfgStatus := "not-checked"
	var cfgErr string
	if *cfgPath != "" {
		if _, err := config.LoadFile(*cfgPath); err != nil {
			cfgStatus = "invalid"
			cfgErr = err.Error()
		} else {
			cfgStatus = "valid"
		}
	}

	_, npmErr := exec.LookPath("npm")
	_, pipErr := exec.LookPath("pip3")
	if pipErr != nil {
		_, pipErr = exec.LookPath("pip")
	}
	_, idDirErr := os.Stat(defaultIdentityDir)
	_, appDirErr := os.Stat(defaultApprovalDir)

	report := map[string]any{
		"schema_version":        1,
		"version":               bi.Version,
		"channel":               bi.Channel,
		"build_status":          bi.BuildStatus,
		"module_path":           bi.ModulePath,
		"goos":                  runtime.GOOS,
		"goarch":                runtime.GOARCH,
		"gateway_mode_ready":    true,
		"monitor_mode_ready":    true,
		"confined_mode_ready":   osIsolationAvailable,
		"os_isolation_note":     osIsolationNote,
		"landlock_abi":          caps.LandlockABI,
		"seccomp":               caps.SeccompOK,
		"namespaces":            caps.UserNamespaces && caps.PIDNamespaces && caps.NetworkNamespaces,
		"npm_available":         npmErr == nil,
		"pip_available":         pipErr == nil,
		"identity_store_exists": idDirErr == nil,
		"approval_store_exists": appDirErr == nil,
		"config_status":         cfgStatus,
		"config_error":          cfgErr,
		"runtime_ml_dependency": false,
	}
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
		if cfgStatus == "invalid" {
			return ExitUsageOrConfig
		}
		return code
	}

	confinedLine := "NOT AVAILABLE (" + osIsolationNote + ")"
	if osIsolationAvailable {
		confinedLine = osIsolationNote
	}
	fmt.Fprintf(ioCfg.Stdout, "kernveil %s (channel=%s status=%s)\nPlatform: %s/%s\nGATEWAY mode: available (MCP stdio mediation only)\nMONITOR mode: available (non-blocking audit)\nCONFINED mode: %s\nInstaller tools: npm=%v pip=%v\nConfig status: %s\n",
		bi.Version, bi.Channel, bi.BuildStatus, runtime.GOOS, runtime.GOARCH, confinedLine, npmErr == nil, pipErr == nil, cfgStatus)
	if cfgErr != "" {
		fmt.Fprintf(ioCfg.Stderr, "config error: %s\n", cfgErr)
		return ExitUsageOrConfig
	}
	return ExitOK
}

func runInit(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	outPath := fs.String("output", "kernveil.json", "output configuration path")
	force := fs.Bool("force", false, "overwrite existing file if present")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %s already exists (use --force to overwrite)\n", *outPath)
			return ExitUsageOrConfig
		}
	}
	cfg := config.DefaultConfig()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: marshal default config: %v\n", err)
		return ExitRuntimeError
	}
	data = append(data, '\n')
	if err := os.WriteFile(*outPath, data, 0o600); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: write %s: %v\n", *outPath, err)
		return ExitRuntimeError
	}
	fmt.Fprintf(ioCfg.Stdout, "Created default-deny %s config at %s\n", cfg.Mode, *outPath)
	return ExitOK
}

func runProxy(ctx context.Context, args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	cfgPath := fs.String("config", "", "path to kernveil.json config (required)")
	profilePath := fs.String("profile", "", "optional CONFINED sandbox profile JSON for upstream MCP confinement")
	stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory when --profile is set")
	idDir := fs.String("identity-dir", defaultIdentityDir, "keyring and cryptographic session store directory")
	appDir := fs.String("approval-dir", defaultApprovalDir, "human approval request and revocation store directory")
	sessionID := fs.String("session-id", "", "optional existing cryptographic kvs-* session id")
	principal := fs.String("principal", "mcp-client", "authenticated client principal name")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	rem := fs.Args()
	if len(rem) > 0 && rem[0] == "--" {
		rem = rem[1:]
	}
	if *cfgPath == "" || len(rem) == 0 {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil proxy --config <kernveil.json> [--profile <sandbox.json>] [--state-dir <dir>] [--identity-dir <dir>] [--approval-dir <dir>] [--session-id <kvs-...>] -- <upstream-cmd> [args...]")
		return ExitUsageOrConfig
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: load config: %v\n", err)
		return ExitUsageOrConfig
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: compile policy: %v\n", err)
		return ExitUsageOrConfig
	}

	rxSpec := runtimeexec.Spec{
		Mode:          runtimeexec.ModeUnconfined,
		Command:       rem[0],
		Args:          rem[1:],
		WorkingDir:    cfg.Execution.WorkingDir,
		AllowedEnv:    cfg.Execution.AllowedEnv,
		HostEnviron:   ioCfg.Environ,
		ShutdownGrace: time.Duration(cfg.Gateway.ShutdownGraceMS) * time.Millisecond,
	}
	var hc sandbox.HostContext
	if *profilePath != "" {
		if err := sandbox.CheckSupported(); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		prof, perr := readProfile(*profilePath)
		if perr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: load sandbox profile: %v\n", perr)
			return ExitUsageOrConfig
		}
		policyDirs := []string{filepath.Dir(*cfgPath), filepath.Dir(*profilePath)}
		var trustDirs []string
		if cfg.Trust.Path != "" {
			trustDirs = append(trustDirs, filepath.Dir(cfg.Trust.Path))
		}
		hc = sandbox.ResolveHostContext(cfg.Audit.Path, *stateDir, policyDirs, trustDirs, nil, nil).
			WithAuthStores(*idDir, *appDir)
		if verr := sandbox.ValidateHostContext(prof, hc); verr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: sandbox profile rejected: %v\n", verr)
			return ExitPolicyDenied
		}
		rxSpec.Mode = runtimeexec.ModeConfined
		rxSpec.Profile = &prof
		rxSpec.AuditPath = cfg.Audit.Path
		rxSpec.StateDir = *stateDir
		rxSpec.IdentityDir = *idDir
		rxSpec.ApprovalDir = *appDir
		rxSpec.HostContext = &hc
		if err := rxSpec.Validate(); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: confinement validation failed: %v\n", err)
			return ExitPolicyDenied
		}
	}

	journal, err := audit.OpenJournal(cfg.Audit.Path, cfg.Audit.RedactKeys)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: open audit journal: %v\n", err)
		return ExitRuntimeError
	}
	defer func() {
		if closeErr := journal.Close(); closeErr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: close audit journal: %v\n", closeErr)
		}
	}()
	if rxSpec.Mode == runtimeexec.ModeConfined {
		rxSpec.AuditJournal = journal
	}

	proc, err := runtimeexec.Start(ctx, rxSpec)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: start upstream server: %v\n", err)
		if *profilePath != "" {
			if strings.Contains(err.Error(), sandbox.ReasonDeniedExecutable) ||
				strings.Contains(err.Error(), sandbox.ReasonDeniedProtectedPath) ||
				strings.Contains(err.Error(), sandbox.ReasonDeniedProfile) {
				return ExitPolicyDenied
			}
			if strings.Contains(err.Error(), sandbox.ReasonAttestationFailed) ||
				strings.Contains(err.Error(), sandbox.ReasonConfinementFailed) {
				return ExitIntegrityFailed
			}
		}
		return ExitRuntimeError
	}
	defer func() {
		_ = proc.Shutdown()
	}()

	endpoint := &gateway.PipeEndpoint{
		In:      proc.Stdin(),
		Out:     proc.Stdout(),
		CloseFn: proc.Shutdown,
	}
	gw, err := gateway.New(cfg, engine, journal, ioCfg.Stdin, ioCfg.Stdout, ioCfg.Stderr, endpoint)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: initialize gateway: %v\n", err)
		return ExitRuntimeError
	}
	if *sessionID != "" {
		gw.SetSessionID(*sessionID)
	}
	needAuth := *sessionID != "" || configHasRequireApproval(cfg)
	if !needAuth {
		if _, serr := os.Stat(filepath.Join(*idDir, "keyring.json")); serr == nil {
			needAuth = true
		}
	}
	if needAuth {
		svc, cleanAuth, aerr := openAuthServiceFromDirs(*idDir, *appDir, *sessionID != "", cfg.Audit.Path)
		if aerr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: initialize authorization stores: %v\n", aerr)
			return ExitRuntimeError
		}
		defer cleanAuth()
		svc.Audit = journal
		gw.SetAuthorization(svc, *principal)
	}
	boundaryLabel := "UNCONFINED"
	if proc.Confined() {
		boundaryLabel = "CONFINED"
	}
	fmt.Fprintf(ioCfg.Stderr, "[kernveil] mode=%s execution=%s session=%s server_id=%s policy=%s (stdout reserved for MCP JSON-RPC)\n",
		cfg.Mode, boundaryLabel, gw.SessionID(), cfg.Gateway.ServerID, cfg.PolicyVersion)

	if err := gw.Run(ctx); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: gateway terminated: %v\n", err)
		return ExitRuntimeError
	}
	return ExitOK
}

func runPolicy(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil policy <validate|explain|simulate> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		cfgPath := fs.String("config", "", "path to kernveil.json")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *cfgPath == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil policy validate --config <kernveil.json> [--json]")
			return ExitUsageOrConfig
		}
		cfg, err := config.LoadFile(*cfgPath)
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
				"valid":          true,
				"mode":           cfg.Mode,
				"policy_version": cfg.PolicyVersion,
				"rule_count":     len(cfg.Policy.Rules),
			})
		}
		fmt.Fprintf(ioCfg.Stdout, "VALID: mode=%s policy_version=%s rules=%d default_action=%s\n",
			cfg.Mode, cfg.PolicyVersion, len(cfg.Policy.Rules), cfg.Policy.DefaultAction)
		return ExitOK

	case "explain":
		fs := flag.NewFlagSet("policy explain", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		cfgPath := fs.String("config", "", "path to kernveil.json")
		serverID := fs.String("server", "", "server id (defaults to config gateway.server_id)")
		toolName := fs.String("tool", "", "tool name (required)")
		operation := fs.String("operation", "tools/call", "operation name")
		capability := fs.String("capability", "", "requested capability")
		rawArgs := fs.String("args", "{}", "JSON object of tool arguments")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *cfgPath == "" || *toolName == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil policy explain --config <kernveil.json> --tool <name> [--server <id>] [--args '{}'] [--json]")
			return ExitUsageOrConfig
		}
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		engine, err := policy.NewEngine(cfg)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		var parsedArgs map[string]any
		if err := json.Unmarshal([]byte(*rawArgs), &parsedArgs); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: invalid --args JSON: %v\n", err)
			return ExitUsageOrConfig
		}
		sid := *serverID
		if sid == "" {
			sid = cfg.Gateway.ServerID
		}
		dec := engine.Evaluate(policy.ActionContext{
			SessionID:     "cli-explain",
			ServerID:      sid,
			ToolName:      *toolName,
			Operation:     *operation,
			Capability:    *capability,
			PolicyVersion: cfg.PolicyVersion,
			Args:          parsedArgs,
		})
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, dec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Decision: %s (allowed=%v)\nReasonCode: %s\nMode: %s\nPolicyVersion: %s\nExplanation: %s\n",
			dec.EffectiveEffect, dec.Allowed, dec.ReasonCode, dec.Mode, dec.PolicyVersion, dec.Explanation)
		if len(dec.FailedRules) > 0 {
			fmt.Fprintf(ioCfg.Stdout, "FailedRules: %s\n", strings.Join(dec.FailedRules, ", "))
		}
		return ExitOK

	case "simulate":
		return runPolicySimulate(args[1:], ioCfg)

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown policy subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runPackage(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil package <check|inspect|verify|explain> --registry <pypi|npm> --name <pkg> [--version <ver>] [--json]"); !ok {
		return code
	}
	switch args[0] {
	case "inspect":
		return runPackageInspect(ctx, args[1:], ioCfg)
	case "verify", "explain":
		return runPackageVerify(ctx, args[0], args[1:], ioCfg)
	case "check":
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown package subcommand %q\n", args[0])
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil package check --registry <pypi|npm> --name <pkg> [--version <ver>] [--config <path>] [--min-age-days <N>] [--json]")
		return ExitUsageOrConfig
	}
	fs := flag.NewFlagSet("package check", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	eco := fs.String("registry", "", "registry ecosystem: pypi or npm")
	name := fs.String("name", "", "package name")
	ver := fs.String("version", "", "optional exact version")
	cfgPath := fs.String("config", "", "optional kernveil.json for allow/deny/age policy")
	minAge := fs.Int("min-age-days", -1, "override minimum package age days")
	baseURL := fs.String("registry-url", "", "optional custom HTTPS registry base URL")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
		return code
	}
	if *eco == "" || *name == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil package check --registry <pypi|npm> --name <pkg> [--version <ver>] [--json]")
		return ExitUsageOrConfig
	}

	scCfg := config.DefaultConfig().SupplyChain
	if *cfgPath != "" {
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: load config: %v\n", err)
			return ExitUsageOrConfig
		}
		scCfg = cfg.SupplyChain
	}
	if *minAge >= 0 {
		scCfg.MinPackageAgeDays = *minAge
	}

	opts := registry.Options{
		BaseURL:          *baseURL,
		Timeout:          time.Duration(scCfg.HTTPTimeoutMS) * time.Millisecond,
		MaxResponseBytes: int64(scCfg.MaxResponseBytes),
	}
	var client registry.Client
	var err error
	switch strings.ToLower(*eco) {
	case registry.EcosystemPyPI:
		client, err = registry.NewPyPIClient(opts)
	case registry.EcosystemNPM:
		client, err = registry.NewNPMClient(opts)
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unsupported registry %q (expected pypi or npm)\n", *eco)
		return ExitUsageOrConfig
	}
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: initialize registry client: %v\n", err)
		return ExitUsageOrConfig
	}

	checker := supplychain.NewChecker(scCfg, nil, client)
	res := checker.Evaluate(ctx, *eco, *name, *ver)
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, res)
		if code != ExitOK {
			return code
		}
	} else {
		fmt.Fprintf(ioCfg.Stdout, "Status: %s (allowed=%v)\nPackage: %s:%s (canonical=%s version=%s)\nExplanation: %s\nNotice: %s\n",
			res.Status, res.Allowed, res.Ecosystem, res.RequestedName, res.CanonicalName, res.ResolvedVer, res.Explanation, res.TrustDisclaimer)
	}
	if !res.Allowed {
		return ExitPolicyDenied
	}
	return ExitOK
}

func runAudit(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil audit <list|verify|search|rotate|checkpoint> --audit <path> [--json]"); !ok {
		return code
	}
	switch args[0] {
	case "checkpoint", "search", "rotate":
		return runAuditM05(args[0], args[1:], ioCfg)
	case "list":
		fs := flag.NewFlagSet("audit list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
		limit := fs.Int("limit", 25, "max trailing records to show (0=all)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		recs, err := audit.ListFile(*auditPath, *limit)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: read audit journal: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"records": recs, "count": len(recs)})
		}
		for _, r := range recs {
			fmt.Fprintf(ioCfg.Stdout, "#%d %s [%s] %s target=%s decision=%s reason=%s outcome=%s\n",
				r.Sequence, r.TimestampUTC, r.Mode, r.ActionCategory, r.TargetIdentity, r.Decision, r.ReasonCode, r.Outcome)
		}
		return ExitOK

	case "verify":
		fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "path to audit journal")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		vr, err := audit.VerifyFile(*auditPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: verify audit journal: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, vr)
			if !vr.Valid {
				return ExitIntegrityFailed
			}
			return code
		}
		fmt.Fprintf(ioCfg.Stdout, "Valid: %v\nRecords: %d\nHeadSequence: %d\nHeadHash: %s\nNotice: %s\n",
			vr.Valid, vr.RecordCount, vr.HeadSequence, vr.HeadHash, vr.TrustLimitNote)
		if !vr.Valid {
			fmt.Fprintf(ioCfg.Stderr, "Integrity error: %s\n", vr.Error)
			return ExitIntegrityFailed
		}
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown audit subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func writeJSON(out, errOut io.Writer, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(errOut, "error: encode json output: %v\n", err)
		return ExitRuntimeError
	}
	b = append(b, '\n')
	if _, err := out.Write(b); err != nil {
		fmt.Fprintf(errOut, "error: write output: %v\n", err)
		return ExitRuntimeError
	}
	return ExitOK
}
