// Supply-chain CLI commands: package verification, dependency inspection, artifact
// and provenance verification, installation planning/mediation, SBOM export and cache
// administration. Every command is non-executing except `install apply`, which needs
// explicit confirmation.
package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/cache"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/depgraph"
	"github.com/aaryx/kernveil/internal/installer"
	"github.com/aaryx/kernveil/internal/installplan"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/provenance"
	"github.com/aaryx/kernveil/internal/registry"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/sbom"
	"github.com/aaryx/kernveil/internal/supplypolicy"
	"github.com/aaryx/kernveil/internal/vuln"
)

// repeatedFlag collects a repeatable string flag.
type repeatedFlag []string

func (r *repeatedFlag) String() string { return strings.Join(*r, ",") }
func (r *repeatedFlag) Set(v string) error {
	*r = append(*r, v)
	return nil
}

func runDependency(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil dependency <scan|graph> (--lockfile <path> | --requirements <path>) [--policy <path>] [--json]"); !ok {
		return code
	}
	switch args[0] {
	case "scan", "graph":
		fs := flag.NewFlagSet("dependency "+args[0], flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		lockPath := fs.String("lockfile", "", "npm package-lock.json / npm-shrinkwrap.json")
		reqPath := fs.String("requirements", "", "Python requirements file with --hash pins")
		policyPath := fs.String("policy", "", "supply-chain policy JSON")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if (*lockPath == "") == (*reqPath == "") {
			fmt.Fprintln(ioCfg.Stderr, "error: provide exactly one of --lockfile or --requirements")
			return ExitUsageOrConfig
		}
		g, err := parseGraphFile(*lockPath, *reqPath, depgraph.DefaultLimits())
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: parse dependency input: %v\n", err)
			return ExitRuntimeError
		}
		if args[0] == "graph" {
			digest, _ := g.Digest()
			report := map[string]any{"graph": g, "graph_digest": digest}
			if *asJSON {
				return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
			}
			fmt.Fprintf(ioCfg.Stdout, "Format: %s\nNodes: %d\nEdges: %d\nRoots: %d\nCycles: %d\nMaxDepth: %d\nClosureEstablished: %v\nPinnedSet: %v\nReason: %s\nGraphDigest: %s\n",
				g.Format, len(g.Nodes), len(g.Edges), len(g.Roots), g.Cycles, g.MaxDepth,
				g.Completeness.ClosureEstablished, g.Completeness.PinnedSet, g.Completeness.Reason, digest)
			for _, n := range g.Nodes {
				fmt.Fprintf(ioCfg.Stdout, "  %s/%s@%s source=%s depth=%d scripts=%v\n", n.Ecosystem, n.Name, n.Version, n.Source, n.Depth, n.HasInstallScript)
			}
			return ExitOK
		}
		engine, err := loadSupplyEngine(*policyPath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		dec := engine.EvaluateGraph(&g, time.Now())
		report := map[string]any{
			"graph":          g,
			"decision":       dec,
			"policy_version": engine.PolicyVersion(),
			"policy_digest":  engine.PolicyDigest(),
			"graph_digest":   mustGraphDigest(g),
		}
		if *asJSON {
			code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
			if code != ExitOK {
				return code
			}
		} else {
			fmt.Fprintf(ioCfg.Stdout, "Decision: %s\nPrimaryReason: %s\nExplanation: %s\nFormat: %s nodes=%d edges=%d cycles=%d depth=%d closure=%v pinned=%v\n",
				allowedWord(dec.Allowed), dec.PrimaryReason, dec.Explanation, g.Format, len(g.Nodes), len(g.Edges), g.Cycles, g.MaxDepth,
				g.Completeness.ClosureEstablished, g.Completeness.PinnedSet)
		}
		if !dec.Allowed {
			return ExitPolicyDenied
		}
		return ExitOK
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown dependency subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runArtifact(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil artifact <verify|store> --file <path> (--sha256 <hex> | --sha512 <hex> | --digest <algo:hex> | --sri <sri>) [--size N] [--json]"); !ok {
		return code
	}
	switch args[0] {
	case "verify", "store":
		fs := flag.NewFlagSet("artifact "+args[0], flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		filePath := fs.String("file", "", "artifact file to verify")
		sha256Hex := fs.String("sha256", "", "expected SHA-256 hex")
		sha512Hex := fs.String("sha512", "", "expected SHA-512 hex")
		sriValue := fs.String("sri", "", "expected Subresource Integrity metadata")
		var digests repeatedFlag
		fs.Var(&digests, "digest", "expected digest (algorithm:hex), repeatable")
		size := fs.Int64("size", 0, "expected artifact size in bytes")
		maxBytes := fs.Int64("max-bytes", 0, "maximum artifact size in bytes")
		storeDir := fs.String("store", "", "content-addressed store directory (required for store)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *filePath == "" {
			fmt.Fprintln(ioCfg.Stderr, "error: --file is required")
			return ExitUsageOrConfig
		}
		expected, err := collectExpected(*sha256Hex, *sha512Hex, *sriValue, digests)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		exp := artifact.Expected{Digests: expected, Size: *size, MaxBytes: *maxBytes}
		res, err := artifact.VerifyFile(*filePath, exp)
		if err != nil {
			if *asJSON {
				_ = writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"verified": false, "error": err.Error()})
			} else {
				fmt.Fprintf(ioCfg.Stderr, "ARTIFACT REJECTED: %v\n", err)
			}
			return ExitIntegrityFailed
		}
		report := map[string]any{"verified": true, "size": res.Size, "digests": res.Digests, "file": *filePath}
		if args[0] == "store" {
			if *storeDir == "" {
				fmt.Fprintln(ioCfg.Stderr, "error: --store is required for artifact store")
				return ExitUsageOrConfig
			}
			st, err := artifact.Open(*storeDir)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
				return ExitRuntimeError
			}
			f, err := os.Open(*filePath)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
				return ExitRuntimeError
			}
			defer f.Close()
			_, addr, err := st.Put(f, exp)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: store artifact: %v\n", err)
				return ExitIntegrityFailed
			}
			report["stored_digest"] = addr.String()
			report["store"] = st.Root()
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
		}
		fmt.Fprintf(ioCfg.Stdout, "VERIFIED: %s (%d bytes)\n", *filePath, res.Size)
		for _, k := range sortedKeys(res.Digests) {
			fmt.Fprintf(ioCfg.Stdout, "  %s:%s\n", k, res.Digests[k])
		}
		if v, ok := report["stored_digest"]; ok {
			fmt.Fprintf(ioCfg.Stdout, "Stored: %s\n", v)
		}
		return ExitOK
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown artifact subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runProvenance(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil provenance <verify|root> ..."); !ok {
		return code
	}
	if args[0] == "root" {
		return runProvenanceRoot(args[1:], ioCfg)
	}
	if args[0] != "verify" {
		fmt.Fprintf(ioCfg.Stderr, "error: unknown provenance subcommand %q\n", args[0])
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil provenance verify --envelope <path> --digest <algo:hex> [--key id=hex | --sigstore-root <dir> --oidc-issuer <url> --cert-san <san>] [--json]")
		return ExitUsageOrConfig
	}
	fs := flag.NewFlagSet("provenance verify", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	envPath := fs.String("envelope", "", "attestation envelope or Sigstore/PEP 740 bundle JSON file")
	ecosystem := fs.String("ecosystem", "", "package ecosystem")
	name := fs.String("name", "", "package name")
	version := fs.String("version", "", "package version")
	sigstoreRoot := fs.String("sigstore-root", "", "trusted Sigstore TrustRootStore directory")
	historicalRoot := fs.String("historical-root-id", "", "explicit rotated/retired root_id for historical audit")
	requireGHHosted := fs.Bool("require-github-hosted", false, "require Fulcio github-hosted runner OID extension")
	var digestFlags repeatedFlag
	var keys repeatedFlag
	var predicates repeatedFlag
	var builders repeatedFlag
	var oidcIssuers repeatedFlag
	var certSANs repeatedFlag
	var sourceRepos repeatedFlag
	var workflows repeatedFlag
	fs.Var(&digestFlags, "digest", "expected artifact digest (algorithm:hex), repeatable")
	fs.Var(&keys, "key", "trusted Ed25519 public key as id=hex, repeatable")
	fs.Var(&predicates, "predicate-type", "allowed predicate type, repeatable")
	fs.Var(&builders, "builder", "allowed builder id, repeatable")
	fs.Var(&oidcIssuers, "oidc-issuer", "allowed OIDC issuer for rooted Sigstore verification, repeatable")
	fs.Var(&certSANs, "cert-san", "allowed certificate SAN (or regex:<expr>) for rooted Sigstore verification, repeatable")
	fs.Var(&sourceRepos, "source-repo", "allowed source repository URL, repeatable")
	fs.Var(&workflows, "workflow", "allowed GitHub Actions workflow URI/ref, repeatable")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
		return code
	}
	if *envPath == "" {
		fmt.Fprintln(ioCfg.Stderr, "error: --envelope is required")
		return ExitUsageOrConfig
	}
	var expected []artifact.Digest
	for _, raw := range digestFlags {
		d, err := artifact.ParseDigest(raw)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		expected = append(expected, d)
	}
	trusted := map[string]ed25519PublicKey{}
	for _, raw := range keys {
		id, value, ok := strings.Cut(raw, "=")
		if !ok {
			fmt.Fprintf(ioCfg.Stderr, "error: --key must be id=hex\n")
			return ExitUsageOrConfig
		}
		keyID, key, err := provenance.ParseTrustedKeyHex(id, value)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitUsageOrConfig
		}
		trusted[keyID] = key
	}
	envelope, err := os.ReadFile(*envPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: read envelope: %v\n", err)
		return ExitRuntimeError
	}

	var sigProv *provenance.SigstoreProvider
	if *sigstoreRoot != "" {
		trStore, serr := provenance.OpenTrustRootStore(*sigstoreRoot)
		if serr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open sigstore trust root store: %v\n", serr)
			return ExitIntegrityFailed
		}
		sigProv = &provenance.SigstoreProvider{
			RootStore:                 trStore,
			AllowHistoricalRootID:     *historicalRoot,
			RequireGitHubHostedRunner: *requireGHHosted,
			AllowedPredicateTypes:     predicates,
			AllowedBuilders:           builders,
			AllowedOIDCIssuers:        oidcIssuers,
			AllowedCertificateSANs:    certSANs,
		}
	}

	var provider provenance.Provider
	switch {
	case len(trusted) > 0:
		kap := &provenance.KeyedAttestationProvider{
			TrustedKeys:           trusted,
			AllowedPredicateTypes: predicates,
			AllowedBuilders:       builders,
			Sigstore:              sigProv,
		}
		provider = kap
	case sigProv != nil:
		provider = sigProv
	default:
		provider = provenance.UnsupportedProvider{Reason: "no trusted keys or --sigstore-root supplied"}
	}

	exp := provenance.Expected{
		Ecosystem:              *ecosystem,
		Name:                   *name,
		Version:                *version,
		Digests:                expected,
		PredicateTypes:         predicates,
		BuilderIDs:             builders,
		AllowedSourceRepos:     sourceRepos,
		AllowedOIDCIssuers:     oidcIssuers,
		AllowedCertificateSANs: certSANs,
		AllowedWorkflows:       workflows,
	}
	var res provenance.Result
	if kap, ok := provider.(*provenance.KeyedAttestationProvider); ok {
		res, err = kap.VerifyBundle(ctx, envelope, exp)
	} else {
		res, err = provider.Verify(ctx, envelope, exp)
	}
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitRuntimeError
	}
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, res)
		if !res.Verified {
			return ExitPolicyDenied
		}
		return code
	}
	fmt.Fprintf(ioCfg.Stdout, "Status: %s (verified=%v)\nProvider: %s\nSigner: %s\nPredicateType: %s\nBuilder: %s\nSourceRepo: %s\nSubject: %s\nExplanation: %s\n",
		res.Status, res.Verified, res.Provider, res.SignerID, res.PredicateType, res.BuilderID, res.SourceRepo, res.SubjectDigest, res.Explanation)
	if !res.Verified {
		return ExitPolicyDenied
	}
	return ExitOK
}

func runProvenanceRoot(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil provenance root <init|update|revoke|status> --store <dir> [...]"); !ok {
		return code
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("provenance root init", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		storeDir := fs.String("store", "", "trust root store directory (required)")
		profileID := fs.String("profile", "sigstore-public-good", "trust profile identifier")
		rootID := fs.String("root-id", "", "root record identifier (required)")
		filePath := fs.String("file", "", "Sigstore trusted_root.json file path (required)")
		updaterPubKey := fs.String("updater-pubkey", "", "optional pinned 32-byte hex Ed25519 public key required to sign future root updates")
		ttlHours := fs.Int("ttl-hours", 720, "validity window hours before root staleness")
		note := fs.String("note", "", "optional audit note")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *storeDir == "" || *rootID == "" || *filePath == "" || *ttlHours <= 0 {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil provenance root init --store <dir> --root-id <id> --file <trusted_root.json> [--updater-pubkey <hex>] [--ttl-hours 720] [--json]")
			return ExitUsageOrConfig
		}
		raw, err := os.ReadFile(*filePath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: read %s: %v\n", *filePath, err)
			return ExitRuntimeError
		}
		store, err := provenance.OpenTrustRootStore(*storeDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitIntegrityFailed
		}
		now := time.Now().UTC()
		rec, err := store.InitRootWithUpdater(*profileID, *rootID, raw, now.Add(time.Duration(*ttlHours)*time.Hour), now, *note, *updaterPubKey)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Initialized trust root %s (version=%d sha256=%s expires=%s)\n", rec.RootID, rec.Version, rec.SHA256, rec.ExpiresAtUTC)
		return ExitOK
	case "update":
		fs := flag.NewFlagSet("provenance root update", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		storeDir := fs.String("store", "", "trust root store directory (required)")
		rootID := fs.String("root-id", "", "new root record identifier (required)")
		version := fs.Uint64("version", 0, "monotonic root version > active version (required)")
		filePath := fs.String("file", "", "Sigstore trusted_root.json file path (required)")
		expectedSHA := fs.String("sha256", "", "optional expected SHA-256 digest pin")
		updateSig := fs.String("update-sig", "", "Ed25519ctx update signature hex (required when store pins updater-pubkey)")
		expiresAtFlag := fs.String("expires-at", "", "optional explicit RFC3339Nano expires_at_utc matching signed update")
		ttlHours := fs.Int("ttl-hours", 720, "validity window hours when --expires-at is omitted")
		note := fs.String("note", "", "optional audit note")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *storeDir == "" || *rootID == "" || *filePath == "" || *version == 0 || *ttlHours <= 0 {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil provenance root update --store <dir> --root-id <id> --version <N> --file <trusted_root.json> [--sha256 <hex>] [--update-sig <hex>] [--expires-at <rfc3339>] [--json]")
			return ExitUsageOrConfig
		}
		raw, err := os.ReadFile(*filePath)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		store, err := provenance.OpenTrustRootStore(*storeDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitIntegrityFailed
		}
		now := time.Now().UTC()
		expTime := now.Add(time.Duration(*ttlHours) * time.Hour)
		if strings.TrimSpace(*expiresAtFlag) != "" {
			parsedExp, perr := time.Parse(time.RFC3339Nano, strings.TrimSpace(*expiresAtFlag))
			if perr != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: invalid --expires-at: %v\n", perr)
				return ExitUsageOrConfig
			}
			expTime = parsedExp.UTC()
		}
		rec, err := store.UpdateRootSigned(*rootID, *version, raw, *expectedSHA, expTime, now, *note, *updateSig)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			if errorsIs(err, provenance.ErrTrustRootUnauthorized) {
				return ExitPolicyDenied
			}
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, rec)
		}
		fmt.Fprintf(ioCfg.Stdout, "Updated active trust root to %s (version=%d sha256=%s)\n", rec.RootID, rec.Version, rec.SHA256)
		return ExitOK
	case "revoke", "retire":
		fs := flag.NewFlagSet("provenance root "+args[0], flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		storeDir := fs.String("store", "", "trust root store directory (required)")
		rootID := fs.String("root-id", "", "root record identifier (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *storeDir == "" || *rootID == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil provenance root revoke|retire --store <dir> --root-id <id> [--json]")
			return ExitUsageOrConfig
		}
		store, err := provenance.OpenTrustRootStore(*storeDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitIntegrityFailed
		}
		status := provenance.RootStatusRevoked
		if args[0] == "retire" {
			status = provenance.RootStatusRetired
		}
		if err := store.RevokeRoot(*rootID, status, time.Now().UTC()); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitIntegrityFailed
		}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"root_id": *rootID, "status": status})
		}
		fmt.Fprintf(ioCfg.Stdout, "Marked trust root %s as %s\n", *rootID, status)
		return ExitOK
	case "status":
		fs := flag.NewFlagSet("provenance root status", flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		storeDir := fs.String("store", "", "trust root store directory (required)")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		if *storeDir == "" {
			fmt.Fprintln(ioCfg.Stderr, "usage: kernveil provenance root status --store <dir> [--json]")
			return ExitUsageOrConfig
		}
		store, err := provenance.OpenTrustRootStore(*storeDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitIntegrityFailed
		}
		doc := store.Document()
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, doc)
		}
		fmt.Fprintf(ioCfg.Stdout, "Profile: %s\nActiveRoot: %s (version=%d)\nRecords: %d\n", doc.ProfileID, doc.ActiveRootID, doc.ActiveVersion, len(doc.Records))
		return ExitOK
	default:
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil provenance root <init|update|revoke|retire|status> --store <dir>")
		return ExitUsageOrConfig
	}
}

func runInstall(ctx context.Context, args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil install <plan|verify|apply> [flags]"); !ok {
		return code
	}
	switch args[0] {
	case "plan":
		return runInstallPlan(ctx, args[1:], ioCfg)
	case "verify":
		return runInstallVerify(args[1:], ioCfg)
	case "apply":
		return runInstallApply(ctx, args[1:], ioCfg)
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown install subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

func runInstallPlan(ctx context.Context, args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("install plan", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	eco := fs.String("ecosystem", "", "pypi or npm")
	lockPath := fs.String("lockfile", "", "npm package-lock.json / npm-shrinkwrap.json")
	reqPath := fs.String("requirements", "", "Python requirements file with --hash pins")
	targetDir := fs.String("target-dir", "", "existing project directory the installer targets")
	output := fs.String("output", "", "plan output path")
	policyPath := fs.String("policy", "", "supply-chain policy JSON")
	storeDir := fs.String("store", "", "verified artifact store directory")
	name := fs.String("name", "", "root package name (optional; derived from the lockfile)")
	version := fs.String("version", "", "root package exact version (optional; derived from the lockfile)")
	provPath := fs.String("provenance", "", "optional provenance bundle/envelope file for root artifact verification")
	sigstoreRoot := fs.String("sigstore-root", "", "trusted Sigstore TrustRootStore directory for rooted provenance")
	requireGHHosted := fs.Bool("require-github-hosted", false, "require Fulcio github-hosted runner OID extension")
	var keyFlags repeatedFlag
	var oidcIssuers repeatedFlag
	var certSANs repeatedFlag
	var sourceRepos repeatedFlag
	var workflows repeatedFlag
	fs.Var(&keyFlags, "trusted-key", "trusted Ed25519 key id=hex (repeatable)")
	fs.Var(&oidcIssuers, "oidc-issuer", "allowed OIDC issuer for rooted Sigstore verification")
	fs.Var(&certSANs, "cert-san", "allowed certificate SAN for rooted Sigstore verification")
	fs.Var(&sourceRepos, "source-repo", "allowed source repository URL")
	fs.Var(&workflows, "workflow", "allowed GitHub Actions workflow URI/ref")
	ttl := fs.Int("ttl-minutes", 15, "plan lifetime in minutes")
	auditPath := fs.String("audit", "", "optional audit journal path")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *eco == "" || *targetDir == "" || *output == "" || (*lockPath == "") == (*reqPath == "") {
		fmt.Fprintln(ioCfg.Stderr, "error: --ecosystem, --target-dir, --output and exactly one input file are required")
		return ExitUsageOrConfig
	}
	engine, err := loadSupplyEngine(*policyPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	g, err := parseGraphFile(*lockPath, *reqPath, depgraph.DefaultLimits())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: parse dependency input: %v\n", err)
		return ExitRuntimeError
	}
	inputPath := *lockPath
	if inputPath == "" {
		inputPath = *reqPath
	}
	absTarget, err := filepath.Abs(*targetDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitRuntimeError
	}
	absInput, err := filepath.Abs(inputPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitRuntimeError
	}
	relInput, err := filepath.Rel(absTarget, absInput)
	if err != nil || strings.HasPrefix(relInput, "..") {
		fmt.Fprintf(ioCfg.Stderr, "error: input file must be inside --target-dir\n")
		return ExitUsageOrConfig
	}
	doc, err := os.ReadFile(absInput)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: read input: %v\n", err)
		return ExitRuntimeError
	}

	rootName, rootVersion := *name, *version
	if rootName == "" {
		rootName = g.RootName
	}
	if rootVersion == "" {
		rootVersion = g.RootVersion
	}
	if rootName == "" {
		rootName = "root"
	}
	if rootVersion == "" {
		rootVersion = "0.0.0"
	}
	spec := rootName
	if *eco == pkgid.EcosystemPyPI {
		spec = rootName + "==" + rootVersion
	} else {
		spec = rootName + "@" + rootVersion
	}
	rootID, err := pkgid.Parse(*eco, spec, pkgid.Options{})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: root identity: %v\n", err)
		return ExitUsageOrConfig
	}

	op := installplan.OperationNPMCI
	if *eco == pkgid.EcosystemPyPI {
		op = installplan.OperationPipInstallHashes
	}
	var st *artifact.Store
	if *storeDir != "" {
		st, err = artifact.Open(*storeDir)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
	}
	records := make([]installplan.ArtifactRecord, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		rec := installplan.ArtifactRecord{
			Ecosystem: n.Ecosystem, Name: n.Name, Version: n.Version,
			Kind: "tarball", URL: n.ResolvedURL, Status: installplan.VerificationUnverified,
		}
		if n.Ecosystem == pkgid.EcosystemNPM {
			rec.Filename = filepath.Base(strings.SplitN(n.ResolvedURL, "?", 2)[0])
			if rec.Filename == "." || rec.Filename == "" || rec.Filename == "/" {
				rec.Filename = n.Name + "-" + n.Version + ".tgz"
			}
		} else {
			rec.Kind = "python_distribution"
		}
		seen := map[string]struct{}{}
		for algo, hexValue := range n.Digests {
			d, dErr := artifact.ParseDigest(algo + ":" + hexValue)
			if dErr != nil {
				continue
			}
			if _, dup := seen[d.String()]; dup {
				continue
			}
			seen[d.String()] = struct{}{}
			rec.Digests = append(rec.Digests, d)
		}
		sortDigests(rec.Digests)
		if st != nil {
			for _, d := range rec.Digests {
				if _, vErr := st.Verify(d); vErr == nil {
					rec.Status = installplan.VerificationVerified
					rec.VerifiedDigest = d.String()
					break
				}
			}
			if rec.Status == installplan.VerificationVerified {
				// Bind the computed address as an additional accepted digest.
				if addr, aErr := artifact.ParseDigest(rec.VerifiedDigest); aErr == nil {
					found := false
					for _, d := range rec.Digests {
						if d == addr {
							found = true
						}
					}
					if !found {
						rec.Digests = append(rec.Digests, addr)
						sortDigests(rec.Digests)
					}
				}
			}
		}
		if len(rec.Digests) == 0 {
			fmt.Fprintf(ioCfg.Stderr, "error: dependency %s@%s has no usable digest\n", n.Name, n.Version)
			return ExitRuntimeError
		}
		records = append(records, rec)
	}

	verifiedAll := len(records) > 0
	for _, r := range records {
		if r.Status != installplan.VerificationVerified {
			verifiedAll = false
		}
	}

	provStatus := string(provenance.StatusUnsupported)
	if *provPath != "" {
		rawProv, rerr := os.ReadFile(*provPath)
		if rerr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: read provenance: %v\n", rerr)
			return ExitRuntimeError
		}
		trusted := map[string]ed25519PublicKey{}
		for _, raw := range keyFlags {
			id, val, ok := strings.Cut(raw, "=")
			if !ok {
				fmt.Fprintln(ioCfg.Stderr, "error: --trusted-key must be id=hex")
				return ExitUsageOrConfig
			}
			kID, kPub, kErr := provenance.ParseTrustedKeyHex(id, val)
			if kErr != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: %v\n", kErr)
				return ExitUsageOrConfig
			}
			trusted[kID] = kPub
		}
		var sigProv *provenance.SigstoreProvider
		if *sigstoreRoot != "" {
			trStore, serr := provenance.OpenTrustRootStore(*sigstoreRoot)
			if serr != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: open sigstore trust root store: %v\n", serr)
				return ExitIntegrityFailed
			}
			sigProv = &provenance.SigstoreProvider{
				RootStore:                 trStore,
				RequireGitHubHostedRunner: *requireGHHosted,
				AllowedOIDCIssuers:        oidcIssuers,
				AllowedCertificateSANs:    certSANs,
			}
		}
		var expectedDigests []artifact.Digest
		for _, rec := range records {
			expectedDigests = append(expectedDigests, rec.Digests...)
		}
		exp := provenance.Expected{
			Ecosystem: *eco, Name: rootID.CanonicalName, Version: rootID.ExactVersion,
			Digests: expectedDigests, AllowedSourceRepos: sourceRepos,
			AllowedOIDCIssuers: oidcIssuers, AllowedCertificateSANs: certSANs, AllowedWorkflows: workflows,
		}
		var pRes provenance.Result
		switch {
		case len(trusted) > 0:
			kap := &provenance.KeyedAttestationProvider{TrustedKeys: trusted, Sigstore: sigProv}
			pRes, err = kap.VerifyBundle(ctx, rawProv, exp)
		case sigProv != nil:
			pRes, err = sigProv.Verify(ctx, rawProv, exp)
		default:
			pRes = provenance.Result{Status: provenance.StatusUnsupported, Explanation: "no --trusted-key or --sigstore-root supplied"}
		}
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: provenance verification: %v\n", err)
			return ExitRuntimeError
		}
		provStatus = string(pRes.Status)
		if !pRes.Verified {
			fmt.Fprintf(ioCfg.Stderr, "error: provenance verification rejected (%s): %s\n", pRes.Status, pRes.Explanation)
			return ExitPolicyDenied
		}
	}

	// Enforce non-store graph & provenance policy rules during planning so denylisted packages
	// or unverified provenance under RequireProvenance=true cannot materialize an install plan.
	planCheck := engine.EvaluatePlanMeta(
		*eco,
		rootID,
		&g,
		true, // store verification checked separately when --store is omitted
		g.Completeness.ClosureEstablished || g.Completeness.PinnedSet,
		provStatus,
		string(vuln.StatusUnavailable),
		time.Now().UTC(),
	)
	if !planCheck.Allowed {
		fmt.Fprintf(ioCfg.Stderr, "error: supply-chain policy denied install plan (%s): %s\n", planCheck.PrimaryReason, planCheck.Explanation)
		return ExitPolicyDenied
	}

	plan := installplan.Plan{
		Ecosystem:          *eco,
		Operation:          op,
		TargetDir:          absTarget,
		InstallInput:       filepath.ToSlash(relInput),
		InstallInputDigest: installplan.InputDigest(doc),
		RootIdentity:       rootID,
		Graph:              g,
		Artifacts:          records,
		PolicyVersion:      engine.PolicyVersion(),
		PolicyDigest:       engine.PolicyDigest(),
		Verification: installplan.Verification{
			MetadataVerified:       false,
			ArtifactDigestVerified: verifiedAll,
			ClosureEstablished:     g.Completeness.ClosureEstablished,
			PinnedSetComplete:      g.Completeness.PinnedSet,
			ProvenanceStatus:       provStatus,
			VulnerabilityStatus:    string(vuln.StatusUnavailable),
		},
		Restrictions: installRestrictions(engine.Policy()),
	}
	if *ttl > 0 {
		now := time.Now().UTC()
		plan.CreatedAtUTC = now.Format(time.RFC3339Nano)
		plan.ExpiresAtUTC = now.Add(time.Duration(*ttl) * time.Minute).Format(time.RFC3339Nano)
	}
	plan, err = installplan.New(plan, time.Now())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: create plan: %v\n", err)
		return ExitUsageOrConfig
	}
	if err := installplan.WriteFile(*output, plan); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: write plan: %v\n", err)
		return ExitRuntimeError
	}
	if *auditPath != "" {
		if err := appendAudit(*auditPath, audit.EventInput{
			SessionID: "cli-install-plan", ActionCategory: "supply_chain_install_plan",
			TargetIdentity: rootID.String(), PolicyVersion: engine.PolicyVersion(),
			Decision: "ALLOW", ReasonCode: "PLAN_CREATED", Outcome: audit.OutcomeInstallPlanCreated, Mode: config.ModeGateway,
			Metadata: map[string]any{
				"plan_id": plan.PlanID, "plan_digest": plan.PlanDigest,
				"policy_digest": engine.PolicyDigest(), "artifacts": len(plan.Artifacts),
				"verified": verifiedAll,
			},
		}); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: audit plan creation: %v\n", err)
			return ExitRuntimeError
		}
	}
	report := map[string]any{"plan": plan, "path": *output}
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
	}
	fmt.Fprintf(ioCfg.Stdout, "PlanCreated: %s\nDigest: %s\nExpires: %s\nArtifacts: %d (verified=%v)\nClosureEstablished: %v\nPinnedSet: %v\nPath: %s\n",
		plan.PlanID, plan.PlanDigest, plan.ExpiresAtUTC, len(plan.Artifacts), verifiedAll,
		plan.Verification.ClosureEstablished, plan.Verification.PinnedSetComplete, *output)
	if !verifiedAll {
		fmt.Fprintln(ioCfg.Stderr, "notice: not all artifacts were verified in the supplied store; install apply will refuse this plan")
	}
	return ExitOK
}

func runInstallVerify(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("install verify", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	planPath := fs.String("plan", "", "installation plan JSON")
	policyPath := fs.String("policy", "", "supply-chain policy JSON")
	strict := fs.Bool("strict", false, "require verified artifacts and a complete closure/pinned set")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *planPath == "" {
		fmt.Fprintln(ioCfg.Stderr, "error: --plan is required")
		return ExitUsageOrConfig
	}
	engine, err := loadSupplyEngine(*policyPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	plan, err := installplan.LoadFile(*planPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: load plan: %v\n", err)
		return ExitIntegrityFailed
	}
	verify := plan.Validate
	if *strict {
		verify = plan.ValidateStrict
	}
	err = verify(time.Now(), engine.PolicyDigest())
	if err == nil && *strict {
		pDec := engine.EvaluatePlanMeta(
			plan.Ecosystem,
			plan.RootIdentity,
			&plan.Graph,
			plan.Verification.ArtifactDigestVerified,
			plan.Verification.ClosureEstablished || plan.Verification.PinnedSetComplete,
			plan.Verification.ProvenanceStatus,
			plan.Verification.VulnerabilityStatus,
			time.Now().UTC(),
		)
		if !pDec.Allowed {
			err = fmt.Errorf("%w: %s", installplan.ErrPlanPolicyMismatch, pDec.Explanation)
		}
	}
	report := map[string]any{
		"valid": err == nil, "plan_id": plan.PlanID, "plan_digest": plan.PlanDigest,
		"expires_at_utc": plan.ExpiresAtUTC, "strict": *strict,
		"artifacts": len(plan.Artifacts), "verification": plan.Verification,
		"policy_digest": engine.PolicyDigest(),
	}
	if err != nil {
		report["error"] = err.Error()
	}
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
		if err != nil {
			return planErrorExit(err)
		}
		return code
	}
	fmt.Fprintf(ioCfg.Stdout, "Valid: %v\nPlanID: %s\nDigest: %s\nExpires: %s\nArtifacts: %d\nArtifactDigestVerified: %v\nClosureEstablished: %v\nPinnedSetComplete: %v\n",
		err == nil, plan.PlanID, plan.PlanDigest, plan.ExpiresAtUTC, len(plan.Artifacts),
		plan.Verification.ArtifactDigestVerified, plan.Verification.ClosureEstablished, plan.Verification.PinnedSetComplete)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "PLAN REJECTED: %v\n", err)
		return planErrorExit(err)
	}
	return ExitOK
}

func runInstallApply(ctx context.Context, args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("install apply", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	planPath := fs.String("plan", "", "installation plan JSON")
	policyPath := fs.String("policy", "", "supply-chain policy JSON")
	confirm := fs.Bool("confirm", false, "explicitly authorize installer execution")
	dryRun := fs.Bool("dry-run", false, "print the exact installer invocation without executing")
	storeDir := fs.String("store", "", "verified artifact store directory")
	wheelhouse := fs.String("wheelhouse", "", "optional verified offline pip wheelhouse directory (--find-links)")
	pipTarget := fs.String("pip-target", "", "optional isolated workspace target directory for pip install (--target)")
	npmCache := fs.String("npm-cache", "", "optional verified offline npm cache directory (--cache)")
	installerCmd := fs.String("installer", "", "approved installer executable (default: npm/pip)")
	auditPath := fs.String("audit", ".kernveil-audit/audit.jsonl", "mandatory audit journal path")
	profilePath := fs.String("profile", "", "optional CONFINED sandbox profile JSON for confined installer execution")
	stateDir := fs.String("state-dir", ".kernveil-sessions", "session record directory when --profile is set")
	idDir := fs.String("identity-dir", defaultIdentityDir, "keyring and cryptographic session store directory")
	appDir := fs.String("approval-dir", defaultApprovalDir, "human approval store directory")
	trDir := fs.String("trust-root-dir", ".kernveil-trustroots", "provenance trust-root store directory protected from confined writes/reads")
	sessionID := fs.String("session-id", "", "optional cryptographic kvs-* session id")
	approvalID := fs.String("approval-id", "", "optional human approval kva-* request id")
	requireApp := fs.Bool("require-approval", false, "require verified single-use human approval before install")
	principal := fs.String("principal", "local-installer", "authenticated installer principal")
	timeoutMS := fs.Int("timeout-ms", 600000, "installer lifetime bound")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *planPath == "" {
		fmt.Fprintln(ioCfg.Stderr, "error: --plan is required")
		return ExitUsageOrConfig
	}
	engine, err := loadSupplyEngine(*policyPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	plan, err := installplan.LoadFile(*planPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: load plan: %v\n", err)
		return ExitIntegrityFailed
	}
	var sbOpts *installer.SandboxOptions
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
		var policyDirs []string
		if *policyPath != "" {
			policyDirs = append(policyDirs, filepath.Dir(*policyPath))
		}
		policyDirs = append(policyDirs, filepath.Dir(*planPath), filepath.Dir(*profilePath))
		var artifactDirs []string
		if *storeDir != "" {
			artifactDirs = append(artifactDirs, *storeDir)
		}
		hc := sandbox.ResolveHostContext(*auditPath, *stateDir, policyDirs, nil, artifactDirs, nil).
			WithAuthStores(*idDir, *appDir).
			WithTrustRootStore(*trDir)
		sbOpts = &installer.SandboxOptions{
			Profile:      &prof,
			AuditPath:    *auditPath,
			StateDir:     *stateDir,
			IdentityDir:  *idDir,
			ApprovalDir:  *appDir,
			TrustRootDir: *trDir,
			HostContext:  &hc,
		}
	}
	commands := map[string]string{}
	defaultCmd := "npm"
	if plan.Ecosystem == pkgid.EcosystemPyPI {
		defaultCmd = "pip"
	}
	if *installerCmd != "" {
		defaultCmd = *installerCmd
	}
	commands[plan.Ecosystem] = defaultCmd

	if *dryRun {
		spec, err := installer.BuildSpecWithOptions(plan, engine, commands, installer.SpecOptions{
			PipFindLinks: *wheelhouse,
			PipTargetDir: *pipTarget,
			NPMCacheDir:  *npmCache,
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitPolicyDenied
		}
		report := map[string]any{"dry_run": true, "plan_id": plan.PlanID, "command": spec.Command, "args": spec.Args, "dir": spec.Dir}
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
		}
		fmt.Fprintf(ioCfg.Stdout, "DRY RUN (no execution)\nPlan: %s\nCommand: %s\nArgs: %s\nDir: %s\n", plan.PlanID, spec.Command, strings.Join(spec.Args, " "), spec.Dir)
		return ExitOK
	}
	if !*confirm {
		fmt.Fprintln(ioCfg.Stderr, "error: installation requires --confirm (explicit authorization)")
		return ExitPolicyDenied
	}
	journal, err := audit.OpenJournal(*auditPath, nil)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: open audit journal: %v\n", err)
		return ExitRuntimeError
	}
	defer func() { _ = journal.Close() }()
	st, err := artifact.Open(*storeDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: open artifact store: %v\n", err)
		return ExitRuntimeError
	}
	var authSvc *authorization.Service
	if *requireApp || *sessionID != "" || *approvalID != "" {
		svc, cleanAuth, aerr := openAuthServiceFromDirs(*idDir, *appDir, *sessionID != "", *auditPath)
		if aerr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: open authorization stores: %v\n", aerr)
			return ExitRuntimeError
		}
		defer cleanAuth()
		svc.Audit = journal
		authSvc = svc
	}
	mediator := &installer.Mediator{
		Plan:               plan,
		Engine:             engine,
		Journal:            journal,
		Authorization:      authSvc,
		RequireApproval:    *requireApp || *approvalID != "",
		Principal:          *principal,
		Store:              st,
		Sandbox:            sbOpts,
		SessionID:          nonEmptyFallback(*sessionID, "cli-install-"+plan.PlanID),
		Mode:               config.ModeGateway,
		Commands:           commands,
		OfflineWheelDir:    *wheelhouse,
		PipTargetDir:       *pipTarget,
		OfflineNPMCacheDir: *npmCache,
		AllowedEnv:         append([]string(nil), config.DefaultConfig().Execution.AllowedEnv...),
		HostEnviron:        ioCfg.Environ,
		Timeout:            time.Duration(*timeoutMS) * time.Millisecond,
	}
	if sbOpts != nil {
		mediator.Mode = sandbox.ModeConfined
	}
	if len(mediator.HostEnviron) == 0 {
		mediator.HostEnviron = os.Environ()
	}
	out, applyErr := mediator.Apply(ctx, installer.Request{
		PlanDigest: plan.PlanDigest,
		Confirm:    true,
		ApprovalID: *approvalID,
	})
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, out)
		return installOutcomeExit(out, applyErr, code)
	}
	fmt.Fprintf(ioCfg.Stdout, "Authorized: %v\nDispatched: %v\nInstalled: %v\nVerified: %v\nReasonCode: %s\nExplanation: %s\nExitCode: %d\nAuditSequence: %d\n",
		out.Authorized, out.Dispatched, out.Installed, out.Verified, out.ReasonCode, out.Explanation, out.ExitCode, out.AuditSequence)
	if out.StderrTail != "" {
		fmt.Fprintf(ioCfg.Stderr, "installer stderr (tail): %s\n", out.StderrTail)
	}
	return installOutcomeExit(out, applyErr, ExitOK)
}

func runSBOM(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil sbom export --plan <path> (--output <path>|- ) [--json]"); !ok {
		return code
	}
	if args[0] != "export" {
		fmt.Fprintf(ioCfg.Stderr, "error: unknown sbom subcommand %q\n", args[0])
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil sbom export --plan <path> (--output <path>|- ) [--json]")
		return ExitUsageOrConfig
	}
	fs := flag.NewFlagSet("sbom export", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	planPath := fs.String("plan", "", "installation plan JSON")
	output := fs.String("output", "", "output path, or - for stdout")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
		return code
	}
	if *planPath == "" || *output == "" {
		fmt.Fprintln(ioCfg.Stderr, "error: --plan and --output are required")
		return ExitUsageOrConfig
	}
	plan, err := installplan.LoadFile(*planPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: load plan: %v\n", err)
		return ExitIntegrityFailed
	}
	doc, err := sbom.FromPlan(plan, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitIntegrityFailed
	}
	data, err := doc.Marshal()
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitRuntimeError
	}
	if *output == "-" {
		if *asJSON {
			return writeJSON(ioCfg.Stdout, ioCfg.Stderr, map[string]any{"document": doc, "digest": mustDocDigest(doc)})
		}
		if _, err := ioCfg.Stdout.Write(data); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: write output: %v\n", err)
			return ExitRuntimeError
		}
		return ExitOK
	}
	if err := os.WriteFile(*output, data, 0o600); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: write SBOM: %v\n", err)
		return ExitRuntimeError
	}
	report := map[string]any{"output": *output, "components": len(doc.Components), "serial_number": doc.SerialNumber, "digest": mustDocDigest(doc)}
	if *asJSON {
		return writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
	}
	fmt.Fprintf(ioCfg.Stdout, "SBOM written: %s\nComponents: %d\nSerialNumber: %s\nInventoryScope: %s\n", *output, len(doc.Components), doc.SerialNumber, sbom.ScopeResolved)
	return ExitOK
}

func runCache(args []string, ioCfg IO) int {
	if code, ok := handleGroupArgs(args, ioCfg, "usage: kernveil cache <status|verify> --cache <dir> [--json]"); !ok {
		return code
	}
	switch args[0] {
	case "status", "verify":
		fs := flag.NewFlagSet("cache "+args[0], flag.ContinueOnError)
		fs.SetOutput(ioCfg.Stderr)
		dir := fs.String("cache", ".kernveil/cache", "cache directory")
		asJSON := fs.Bool("json", false, "output JSON")
		if code, ok := parseFlagSet(fs, args[1:], ioCfg); !ok {
			return code
		}
		c, err := cache.Open(*dir, cache.Options{})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if args[0] == "status" {
			stats := c.Stats()
			if *asJSON {
				return writeJSON(ioCfg.Stdout, ioCfg.Stderr, stats)
			}
			fmt.Fprintf(ioCfg.Stdout, "Cache: %s\nEntries: %d\nBytes: %d\nMaxEntries: %d\n", stats.Root, stats.Entries, stats.Bytes, stats.MaxEntries)
			return ExitOK
		}
		vr, err := c.Verify()
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
			return ExitRuntimeError
		}
		if *asJSON {
			code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, vr)
			if !vr.Valid {
				return ExitIntegrityFailed
			}
			return code
		}
		fmt.Fprintf(ioCfg.Stdout, "Valid: %v\nChecked: %d\nInvalid: %d\n", vr.Valid, vr.Checked, len(vr.Invalid))
		for _, inv := range vr.Invalid {
			fmt.Fprintf(ioCfg.Stdout, "  %s\n", inv)
		}
		if !vr.Valid {
			return ExitIntegrityFailed
		}
		return ExitOK
	default:
		fmt.Fprintf(ioCfg.Stderr, "error: unknown cache subcommand %q\n", args[0])
		return ExitUsageOrConfig
	}
}

// --- shared helpers ---

func loadSupplyEngine(policyPath string) (*supplypolicy.Engine, error) {
	if policyPath == "" {
		return supplypolicy.New(supplypolicy.DefaultPolicy())
	}
	p, err := supplypolicy.LoadFile(policyPath)
	if err != nil {
		return nil, err
	}
	return supplypolicy.New(p)
}

func parseGraphFile(lockPath, reqPath string, limits depgraph.Limits) (depgraph.Graph, error) {
	path := lockPath
	kind := "npm"
	if path == "" {
		path = reqPath
		kind = "pypi"
	}
	info, err := os.Stat(path)
	if err != nil {
		return depgraph.Graph{}, err
	}
	if info.IsDir() {
		return depgraph.Graph{}, fmt.Errorf("%s is a directory", path)
	}
	if info.Size() > limits.MaxBytes {
		return depgraph.Graph{}, fmt.Errorf("input exceeds %d bytes", limits.MaxBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return depgraph.Graph{}, err
	}
	if kind == "npm" || strings.Contains(string(data), "lockfileVersion") {
		return depgraph.ParseNPMLockfile(data, limits)
	}
	return depgraph.ParsePythonRequirements(data, limits)
}

func registryClient(eco, baseURL string, allowInsecure bool, timeoutMS, maxBytes int) (registry.Client, error) {
	opts := registry.Options{
		BaseURL:           baseURL,
		Timeout:           time.Duration(timeoutMS) * time.Millisecond,
		MaxResponseBytes:  int64(maxBytes),
		AllowInsecureHTTP: allowInsecure,
	}
	switch strings.ToLower(eco) {
	case registry.EcosystemPyPI:
		return registry.NewPyPIClient(opts)
	case registry.EcosystemNPM:
		return registry.NewNPMClient(opts)
	default:
		return nil, fmt.Errorf("unsupported registry %q", eco)
	}
}

func collectExpected(sha256Hex, sha512Hex, sri string, digests []string) ([]artifact.Digest, error) {
	var out []artifact.Digest
	if sha256Hex != "" {
		d, err := artifact.ParseDigest("sha256:" + sha256Hex)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if sha512Hex != "" {
		d, err := artifact.ParseDigest("sha512:" + sha512Hex)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if sri != "" {
		ds, err := artifact.ParseSRI(sri)
		if err != nil {
			return nil, err
		}
		out = append(out, ds...)
	}
	for _, raw := range digests {
		d, err := artifact.ParseDigest(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, artifact.ErrNoExpectedDigest
	}
	return out, nil
}

func appendAudit(path string, ev audit.EventInput) error {
	j, err := audit.OpenJournal(path, nil)
	if err != nil {
		return err
	}
	defer j.Close()
	_, err = j.Append(context.Background(), ev)
	return err
}

func planErrorExit(err error) int {
	if errorsIsAny(err, installplan.ErrPlanModified, installplan.ErrPlanSchema, installplan.ErrPlanIncomplete) {
		return ExitIntegrityFailed
	}
	return ExitPolicyDenied
}

func installOutcomeExit(out installer.Outcome, err error, jsonCode int) int {
	if jsonCode != ExitOK {
		return jsonCode
	}
	switch {
	case out.ReasonCode == installer.CodeDeniedPlan || out.ReasonCode == installer.CodeDeniedConfirmation ||
		out.ReasonCode == installer.CodeDeniedPolicy || out.ReasonCode == installer.CodeDeniedAudit ||
		out.ReasonCode == installer.CodeDeniedArtifact || out.ReasonCode == installer.CodeDeniedInput ||
		out.ReasonCode == installer.CodeDeniedInstaller || out.ReasonCode == installer.CodeInputChanged ||
		out.ReasonCode == installer.CodeDeniedConfinement ||
		(strings.HasPrefix(out.ReasonCode, "APPROVAL_") && out.ReasonCode != "APPROVAL_STORAGE_UNAVAILABLE"):
		return ExitPolicyDenied
	case out.Installed && err == nil && out.ReasonCode == installer.CodeSucceeded:
		return ExitOK
	default:
		return ExitRuntimeError
	}
}

func installRestrictions(p supplypolicy.Policy) []string {
	out := []string{"installer_arguments_derived_from_plan", "no_shell_interpolation", "mandatory_pre_dispatch_audit", "install_input_digest_bound"}
	if !p.AllowInstallScripts {
		out = append(out, "npm_lifecycle_scripts_disabled")
	}
	if p.RequireArtifactDigest {
		out = append(out, "artifact_digest_required")
	}
	return out
}

func allowedWord(v bool) string {
	if v {
		return "ALLOW"
	}
	return "DENY"
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

func sortDigests(ds []artifact.Digest) {
	for i := 0; i < len(ds); i++ {
		for j := i + 1; j < len(ds); j++ {
			if ds[j].String() < ds[i].String() {
				ds[i], ds[j] = ds[j], ds[i]
			}
		}
	}
}

func mustGraphDigest(g depgraph.Graph) string {
	d, err := g.Digest()
	if err != nil {
		return ""
	}
	return d
}

func mustDocDigest(d sbom.Document) string {
	v, err := d.Digest()
	if err != nil {
		return ""
	}
	return v
}

func errorsIsAny(err error, targets ...error) bool {
	for _, t := range targets {
		if errorsIs(err, t) {
			return true
		}
	}
	return false
}
