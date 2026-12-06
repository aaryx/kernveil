package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/fingerprint"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/tooltrust"
)

func splitUpstreamArgs(fs *flag.FlagSet) []string {
	rem := fs.Args()
	if len(rem) > 0 && rem[0] == "--" {
		rem = rem[1:]
	}
	return rem
}

func resolveDiscoveryOptions(cfg *config.Config, cfgPath, profilePath, stateDir string, stderr interface{ Write([]byte) (int, error) }) (DiscoveryOptions, int) {
	if profilePath == "" {
		return DiscoveryOptions{}, ExitOK
	}
	if err := sandbox.CheckSupported(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return DiscoveryOptions{}, ExitUsageOrConfig
	}
	prof, err := readProfile(profilePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load sandbox profile: %v\n", err)
		return DiscoveryOptions{}, ExitUsageOrConfig
	}
	policyDirs := []string{filepath.Dir(cfgPath), filepath.Dir(profilePath)}
	var trustDirs []string
	if cfg.Trust.Path != "" {
		trustDirs = append(trustDirs, filepath.Dir(cfg.Trust.Path))
	}
	hc := sandbox.ResolveHostContext(cfg.Audit.Path, stateDir, policyDirs, trustDirs, nil, nil)
	if err := sandbox.ValidateHostContext(prof, hc); err != nil {
		fmt.Fprintf(stderr, "error: sandbox profile rejected: %v\n", err)
		return DiscoveryOptions{}, ExitPolicyDenied
	}
	return DiscoveryOptions{Profile: &prof, HostContext: &hc, StateDir: stateDir}, ExitOK
}

func runTools(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil tools <list|inspect|fingerprint> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("tools list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		cfgPath := fs.String("config", "", "path to kernveil.json (required)")
		profilePath := fs.String("profile", "", "optional CONFINED sandbox profile JSON")
		stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory when --profile is set")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *cfgPath == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil tools list --config <kernveil.json> [--profile <sandbox.json>] [--json] -- <upstream-cmd> [args...]")
			return ExitUsageOrConfig
		}
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: load config: %v\n", err)
			return ExitUsageOrConfig
		}
		upstream := splitUpstreamArgs(fs)
		if len(upstream) == 0 {
			fmt.Fprintln(ioCfg.Stderr, "error: upstream command is required after --")
			return ExitUsageOrConfig
		}
		dOpts, code := resolveDiscoveryOptions(cfg, *cfgPath, *profilePath, *stateDir, ioCfg.Stderr)
		if code != ExitOK {
			return code
		}
		trust, terr := tooltrust.Open(cfg.Trust.Path)
		res, err := DiscoverWithOptions(ctx, cfg, upstream, ioCfg.Environ, trust, dOpts)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: tool discovery failed: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, res)
		}
		fmt.Fprintf(ioCfg.Stdout, "server_id=%s protocol=%s generation=%d tools=%d complete=%v\n",
			res.ServerID, res.ProtocolVersion, res.Generation, len(res.Tools), res.Complete)
		for _, t := range res.Tools {
			state := res.ToolStates[t.Name]
			if terr != nil {
				state = tooltrust.StateUnavailable
			}
			fmt.Fprintf(ioCfg.Stdout, "%-10s %-28s %s\n", state, t.Name, t.Fingerprint)
		}
		if terr != nil {
			fmt.Fprintf(ioCfg.Stderr, "warning: trust store unavailable (%v); all tools reported UNAVAILABLE\n", terr)
		}
		return ExitOK

	case "inspect":
		fs := flag.NewFlagSet("tools inspect", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		cfgPath := fs.String("config", "", "path to kernveil.json (required)")
		toolName := fs.String("tool", "", "tool name (required)")
		profilePath := fs.String("profile", "", "optional CONFINED sandbox profile JSON")
		stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory when --profile is set")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *cfgPath == "" || *toolName == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil tools inspect --config <kernveil.json> --tool <name> [--profile <sandbox.json>] [--json] -- <upstream-cmd>")
			return ExitUsageOrConfig
		}
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: load config: %v\n", err)
			return ExitUsageOrConfig
		}
		upstream := splitUpstreamArgs(fs)
		if len(upstream) == 0 {
			fmt.Fprintln(ioCfg.Stderr, "error: upstream command is required after --")
			return ExitUsageOrConfig
		}
		dOpts, code := resolveDiscoveryOptions(cfg, *cfgPath, *profilePath, *stateDir, ioCfg.Stderr)
		if code != ExitOK {
			return code
		}
		trust, terr := tooltrust.Open(cfg.Trust.Path)
		res, err := DiscoverWithOptions(ctx, cfg, upstream, ioCfg.Environ, trust, dOpts)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: tool discovery failed: %v\n", err)
			return ExitRuntimeError
		}
		for _, t := range res.Tools {
			if t.Name != *toolName {
				continue
			}
			state := res.ToolStates[t.Name]
			if terr != nil {
				state = tooltrust.StateUnavailable
			}
			report := map[string]any{
				"server_id":           t.ServerID,
				"tool_name":           t.Name,
				"fingerprint":         t.Fingerprint,
				"fingerprint_profile": t.ProfileVersion,
				"catalog_generation":  t.Generation,
				"protocol_version":    t.ProtocolVersion,
				"trust_state":         state,
				"trust_store_error":   errString(terr),
				"description":         t.Description,
				"input_schema":        rawOrNil(t.InputSchema),
				"output_schema":       rawOrNil(t.OutputSchema),
				"annotations":         rawOrNil(t.Annotations),
			}
			if *asJSON {
				return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
			}
			fmt.Fprintf(ioCfg.Stdout, "Tool:            %s/%s\nFingerprint:     %s\nProfile:         %s\nCatalog gen:     %d\nTrust state:     %s\nDescription:     %s\n",
				t.ServerID, t.Name, t.Fingerprint, t.ProfileVersion, t.Generation, state, t.Description)
			return ExitOK
		}
		fmt.Fprintf(ioCfg.Stderr, "error: tool %q was not discovered\n", *toolName)
		return ExitRuntimeError

	case "fingerprint":
		fs := flag.NewFlagSet("tools fingerprint", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		manifestPath := fs.String("manifest", "", "path to a JSON tool manifest (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *manifestPath == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil tools fingerprint --manifest <file.json> [--json]")
			return ExitUsageOrConfig
		}
		data, err := os.ReadFile(*manifestPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: read manifest: %v\n", err)
			return ExitRuntimeError
		}
		def, err := decodeManifest(data)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: invalid manifest: %v\n", err)
			return ExitUsageOrConfig
		}
		fp, err := fingerprint.Compute(def)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: fingerprint: %v\n", err)
			return ExitUsageOrConfig
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{
				"server_id":           def.ServerID,
				"tool_name":           def.Name,
				"fingerprint":         fp,
				"fingerprint_profile": fingerprint.ProfileVersion,
			})
		}
		fmt.Fprintf(ioCfg.Stdout, "Fingerprint: %s\nProfile:     %s\n", fp, fingerprint.ProfileVersion)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown tools subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runTrust(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil trust <list|enroll|revoke> [flags]"); !ok {
		return code
	}
	trustPath := func(fs *flag.FlagSet, direct, cfgPath string) (string, error) {
		if direct != "" {
			return direct, nil
		}
		if cfgPath == "" {
			return "", fmt.Errorf("--trust or --config is required")
		}
		cfg, err := config.LoadFile(cfgPath)
		if err != nil {
			return "", err
		}
		return cfg.Trust.Path, nil
	}

	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("trust list", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		direct := fs.String("trust", "", "path to trust store")
		cfgPath := fs.String("config", "", "path to kernveil.json (uses trust.path)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		path, err := trustPath(fs, *direct, *cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		store, err := tooltrust.Open(path)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: trust store integrity failure (fail closed): %v\n", err)
			return ExitIntegrityFailed
		}
		recs := store.List()
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"path": path, "records": recs, "count": len(recs)})
		}
		fmt.Fprintf(ioCfg.Stdout, "Trust store: %s (%d records)\n", path, len(recs))
		for _, r := range recs {
			fmt.Fprintf(ioCfg.Stdout, "%-10s %-24s %-24s %s\n", r.State, r.ServerID, r.ToolName, r.Fingerprint)
		}
		return ExitOK

	case "enroll":
		fs := flag.NewFlagSet("trust enroll", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		direct := fs.String("trust", "", "path to trust store")
		cfgPath := fs.String("config", "", "path to kernveil.json (uses trust.path)")
		serverID := fs.String("server", "", "configured server identity (required)")
		toolName := fs.String("tool", "", "tool name (required)")
		fp := fs.String("fingerprint", "", "tool fingerprint (64 hex, required)")
		note := fs.String("note", "", "administrative note")
		replace := fs.Bool("replace", false, "replace an existing different trust binding")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *serverID == "" || *toolName == "" || *fp == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil trust enroll --trust <file> --server <id> --tool <name> --fingerprint <hex> [--replace] [--json]")
			return ExitUsageOrConfig
		}
		path, err := trustPath(fs, *direct, *cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		policyVersion := ""
		if *cfgPath != "" {
			if cfg, cerr := config.LoadFile(*cfgPath); cerr == nil {
				policyVersion = cfg.PolicyVersion
			}
		}
		store, err := tooltrust.Open(path)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: trust store integrity failure (fail closed): %v\n", err)
			return ExitIntegrityFailed
		}
		rec, err := store.Enroll(tooltrust.EnrollOpts{
			ServerID: *serverID, ToolName: *toolName, Fingerprint: *fp,
			PolicyVersion: policyVersion, Note: *note, Replace: *replace,
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: enroll: %v\n", err)
			return ExitUsageOrConfig
		}
		if err := store.Save(); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: persist trust store: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "TRUSTED %s/%s fingerprint=%s\n", rec.ServerID, rec.ToolName, rec.Fingerprint)
		return ExitOK

	case "revoke":
		fs := flag.NewFlagSet("trust revoke", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		direct := fs.String("trust", "", "path to trust store")
		cfgPath := fs.String("config", "", "path to kernveil.json (uses trust.path)")
		serverID := fs.String("server", "", "configured server identity (required)")
		toolName := fs.String("tool", "", "tool name (required)")
		note := fs.String("note", "", "administrative note")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *serverID == "" || *toolName == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil trust revoke --trust <file> --server <id> --tool <name> [--json]")
			return ExitUsageOrConfig
		}
		path, err := trustPath(fs, *direct, *cfgPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		store, err := tooltrust.Open(path)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: trust store integrity failure (fail closed): %v\n", err)
			return ExitIntegrityFailed
		}
		rec, err := store.Revoke(*serverID, *toolName, *note, zeroTime())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: revoke: %v\n", err)
			return ExitUsageOrConfig
		}
		if err := store.Save(); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: persist trust store: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "REVOKED %s/%s\n", rec.ServerID, rec.ToolName)
		return ExitOK

	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown trust subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runPolicySimulate(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("policy simulate", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	cfgPath := fs.String("config", "", "path to kernveil.json")
	serverID := fs.String("server", "", "server id (defaults to config gateway.server_id)")
	toolName := fs.String("tool", "", "tool name (required)")
	operation := fs.String("operation", "tools/call", "operation name")
	capability := fs.String("capability", "", "requested capability")
	trustState := fs.String("trust-state", "", "simulated trust state (UNKNOWN/DISCOVERED/TRUSTED/CHANGED/REVOKED/UNAVAILABLE)")
	fp := fs.String("fingerprint", "", "simulated observed tool fingerprint")
	rawArgs := fs.String("args", "{}", "JSON object of tool arguments")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *cfgPath == "" || *toolName == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil policy simulate --config <kernveil.json> --tool <name> [--trust-state S] [--fingerprint H] [--args '{}'] [--json]")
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
	argsMap := map[string]any{}
	if err := json.Unmarshal([]byte(*rawArgs), &argsMap); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: invalid --args JSON: %v\n", err)
		return ExitUsageOrConfig
	}
	sid := *serverID
	if sid == "" {
		sid = cfg.Gateway.ServerID
	}
	dec := engine.Simulate(policy.ActionContext{
		SessionID:     "cli-simulation",
		ServerID:      sid,
		ToolName:      *toolName,
		Operation:     *operation,
		Capability:    *capability,
		PolicyVersion: cfg.PolicyVersion,
		Args:          argsMap,
		TrustState:    *trustState,
		Fingerprint:   *fp,
	})
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, dec)
	}
	fmt.Fprintf(ioCfg.Stdout, "SIMULATED (no action dispatched)\nDecision: %s (allowed=%v)\nReasonCode: %s\nTrustState: %s\nExplanation: %s\n",
		dec.EffectiveEffect, dec.Allowed, dec.ReasonCode, dec.TrustState, dec.Explanation)
	if len(dec.MatchedRules) > 0 {
		fmt.Fprintf(ioCfg.Stdout, "MatchedRules: %s\n", strings.Join(dec.MatchedRules, ", "))
	}
	if len(dec.FailedRules) > 0 {
		sort.Strings(dec.FailedRules)
		fmt.Fprintf(ioCfg.Stdout, "FailedRules: %s\n", strings.Join(dec.FailedRules, ", "))
	}
	return ExitOK
}

func decodeManifest(data []byte) (fingerprint.Definition, error) {
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return fingerprint.Definition{}, err
	}
	// Accept both snake_case and camelCase keys for operator convenience.
	renamed := make(map[string]json.RawMessage, len(raw))
	for k, v := range raw {
		switch k {
		case "server_id":
			renamed["kernveil_server_id"] = v
		case "input_schema":
			renamed["inputSchema"] = v
		case "output_schema":
			renamed["outputSchema"] = v
		default:
			renamed[k] = v
		}
	}
	var serverID string
	if v, ok := renamed["kernveil_server_id"]; ok {
		if err := json.Unmarshal(v, &serverID); err != nil {
			return fingerprint.Definition{}, fmt.Errorf("server_id must be a string")
		}
		delete(renamed, "kernveil_server_id")
	}
	def, err := fingerprint.DefinitionFromMap(serverID, renamed)
	if err != nil {
		return fingerprint.Definition{}, err
	}
	if strings.TrimSpace(def.ServerID) == "" || strings.TrimSpace(def.Name) == "" {
		return fingerprint.Definition{}, fmt.Errorf("manifest requires server_id and name")
	}
	return def, nil
}

func zeroTime() (t time.Time) { return time.Time{} }

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func rawOrNil(raw json.RawMessage) any {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.RawMessage(raw)
}
