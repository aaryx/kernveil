// Package-level supply-chain verification commands.
package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/provenance"
	"github.com/aaryx/kernveil/internal/registry"
	"github.com/aaryx/kernveil/internal/supplypolicy"
	"github.com/aaryx/kernveil/internal/vuln"
)

type ed25519PublicKey = ed25519.PublicKey

func errorsIs(err, target error) bool { return errors.Is(err, target) }

func runPackageInspect(ctx context.Context, args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("package inspect", flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	eco := fs.String("registry", "", "pypi or npm")
	name := fs.String("name", "", "package name")
	version := fs.String("version", "", "exact version (optional)")
	baseURL := fs.String("registry-url", "", "explicit registry base URL")
	allowInsecure := fs.Bool("allow-insecure-registry", false, "TEST ONLY: allow http registry")
	timeoutMS := fs.Int("timeout-ms", 10000, "registry request timeout")
	maxBytes := fs.Int("max-response-bytes", 4<<20, "registry response bound")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *eco == "" || *name == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil package inspect --registry <pypi|npm> --name <pkg> [--version <v>] [--json]")
		return ExitUsageOrConfig
	}
	client, err := registryClient(*eco, *baseURL, *allowInsecure, *timeoutMS, *maxBytes)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	meta, fetchErr := client.FetchMetadata(ctx, *name, *version)
	report := map[string]any{"metadata": meta, "error": nil}
	if fetchErr != nil {
		report["error"] = fetchErr.Error()
	}
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
		if fetchErr != nil {
			return packageLookupExit(fetchErr)
		}
		return code
	}
	fmt.Fprintf(ioCfg.Stdout, "Package: %s:%s (canonical=%s)\nResolvedVersion: %s\nExists: %v VersionExists: %v Yanked: %v\nRequiresPython: %s\nInstallScripts: %v\nArtifacts: %d\nDependencies: %d\nNotice: metadata presence is not trust.\n",
		meta.Ecosystem, meta.RequestedName, meta.CanonicalName, meta.ResolvedVer, meta.Exists, meta.VersionExists, meta.Yanked,
		meta.RequiresPython, meta.InstallScripts, len(meta.Artifacts), len(meta.Dependencies))
	for _, a := range meta.Artifacts {
		fmt.Fprintf(ioCfg.Stdout, "  artifact %s kind=%s size=%d digests=%s attestation=%v\n", a.Filename, a.Kind, a.Size, digestMapString(a.Digests), a.Attestation)
	}
	if fetchErr != nil {
		fmt.Fprintf(ioCfg.Stderr, "lookup failed: %v\n", fetchErr)
		return packageLookupExit(fetchErr)
	}
	return ExitOK
}

func runPackageVerify(ctx context.Context, command string, args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("package "+command, flag.ContinueOnError)
	fs.SetOutput(ioCfg.Stderr)
	eco := fs.String("registry", "", "pypi or npm")
	name := fs.String("name", "", "package name")
	version := fs.String("version", "", "exact version")
	policyPath := fs.String("policy", "", "supply-chain policy JSON")
	cfgPath := fs.String("config", "", "optional kernveil.json (supply_chain defaults)")
	baseURL := fs.String("registry-url", "", "explicit registry base URL")
	allowInsecure := fs.Bool("allow-insecure-registry", false, "TEST ONLY: allow http registry")
	artifactPath := fs.String("artifact", "", "local artifact file to verify against registry-declared digests")
	storeDir := fs.String("store", "", "optional artifact store for the verified file")
	osvEnabled := fs.Bool("osv", false, "query the OSV API for this exact version")
	sigstoreRoot := fs.String("sigstore-root", "", "trusted Sigstore TrustRootStore directory")
	historicalRoot := fs.String("historical-root-id", "", "explicit rotated/retired root_id for historical audit")
	requireGHHosted := fs.Bool("require-github-hosted", false, "require Fulcio github-hosted runner OID extension")
	var envFlag repeatedFlag
	var keyFlags repeatedFlag
	var predicates repeatedFlag
	var builders repeatedFlag
	var oidcIssuers repeatedFlag
	var certSANs repeatedFlag
	var sourceRepos repeatedFlag
	var workflows repeatedFlag
	fs.Var(&envFlag, "provenance", "attestation envelope or bundle to verify (repeatable; one used)")
	fs.Var(&keyFlags, "trusted-key", "trusted Ed25519 key id=hex (repeatable)")
	fs.Var(&predicates, "predicate-type", "allowed predicate type (repeatable)")
	fs.Var(&builders, "builder", "allowed builder id (repeatable)")
	fs.Var(&oidcIssuers, "oidc-issuer", "allowed OIDC issuer for rooted Sigstore verification")
	fs.Var(&certSANs, "cert-san", "allowed certificate SAN for rooted Sigstore verification")
	fs.Var(&sourceRepos, "source-repo", "allowed source repository URL")
	fs.Var(&workflows, "workflow", "allowed GitHub Actions workflow URI/ref")
	auditPath := fs.String("audit", "", "optional audit journal path")
	timeoutMS := fs.Int("timeout-ms", 10000, "registry request timeout")
	maxBytes := fs.Int("max-response-bytes", 4<<20, "registry response bound")
	asJSON := fs.Bool("json", false, "output JSON")
	if code, ok := parseFlagSet(fs, args, ioCfg); !ok {
		return code
	}
	if *eco == "" || *name == "" {
		fmt.Fprintln(ioCfg.Stderr, "usage: kernveil package verify --registry <pypi|npm> --name <pkg> --version <v> [--policy <path>] [--artifact <file>] [--json]")
		return ExitUsageOrConfig
	}

	engine, err := loadSupplyPolicyEngine(*policyPath, *cfgPath)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	spec := *name
	if *version != "" {
		if *eco == pkgid.EcosystemPyPI {
			spec = *name + "==" + *version
		} else {
			spec = *name + "@" + *version
		}
	}
	identity, err := pkgid.Parse(*eco, spec, pkgid.Options{})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: invalid package reference: %v\n", err)
		return ExitUsageOrConfig
	}

	candidate := supplypolicy.Candidate{Identity: identity, PackageOnly: true}
	client, err := registryClient(*eco, *baseURL, *allowInsecure, *timeoutMS, *maxBytes)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: %v\n", err)
		return ExitUsageOrConfig
	}
	meta, fetchErr := client.FetchMetadata(ctx, *name, *version)
	if fetchErr != nil {
		candidate.LookupError = classifiedLookupError(fetchErr)
		candidate.MetadataPresent = false
	} else {
		candidate.MetadataPresent = true
		candidate.MetadataFetchedAt = time.Now().UTC()
		now := time.Now().UTC()
		if meta.PackageCreatedAtUTC != nil {
			candidate.PackageAgeDays = ageDays(now, *meta.PackageCreatedAtUTC)
		} else if meta.VersionPublishedAtUTC != nil {
			candidate.PackageAgeDays = ageDays(now, *meta.VersionPublishedAtUTC)
		}
		if meta.VersionPublishedAtUTC != nil {
			candidate.VersionAgeDays = ageDays(now, *meta.VersionPublishedAtUTC)
		}
		candidate.Artifacts = registryArtifactEvidence(meta)
		if *artifactPath != "" {
			if err := applyLocalArtifact(candidate.Artifacts, *artifactPath, *storeDir, int64(*maxBytes)); err != nil {
				fmt.Fprintf(ioCfg.Stderr, "error: artifact verification: %v\n", err)
				candidate.Artifacts = nil
				return ExitIntegrityFailed
			}
		}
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

	var provProvider provenance.Provider = provenance.UnsupportedProvider{}
	var envelope []byte
	if len(envFlag) > 0 {
		envelope, err = os.ReadFile(envFlag[0])
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: read provenance envelope: %v\n", err)
			return ExitRuntimeError
		}
	}
	trusted := map[string]ed25519PublicKey{}
	for _, raw := range keyFlags {
		id, value, ok := strings.Cut(raw, "=")
		if !ok {
			fmt.Fprintf(ioCfg.Stderr, "error: --trusted-key must be id=hex\n")
			return ExitUsageOrConfig
		}
		keyID, key, kErr := provenance.ParseTrustedKeyHex(id, value)
		if kErr != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: %v\n", kErr)
			return ExitUsageOrConfig
		}
		trusted[keyID] = key
	}
	switch {
	case len(trusted) > 0:
		provProvider = &provenance.KeyedAttestationProvider{
			TrustedKeys:           trusted,
			AllowedPredicateTypes: predicates,
			AllowedBuilders:       builders,
			Sigstore:              sigProv,
		}
	case sigProv != nil:
		provProvider = sigProv
	}
	var expectedDigests []artifact.Digest
	for _, ev := range candidate.Artifacts {
		expectedDigests = append(expectedDigests, ev.DeclaredDigests...)
	}
	exp := provenance.Expected{
		Ecosystem: *eco, Name: identity.CanonicalName, Version: identity.ExactVersion, Digests: expectedDigests,
		PredicateTypes: predicates, BuilderIDs: builders,
		AllowedSourceRepos: sourceRepos, AllowedOIDCIssuers: oidcIssuers, AllowedCertificateSANs: certSANs, AllowedWorkflows: workflows,
	}
	var provRes provenance.Result
	if kap, ok := provProvider.(*provenance.KeyedAttestationProvider); ok {
		provRes, err = kap.VerifyBundle(ctx, envelope, exp)
	} else {
		provRes, err = provProvider.Verify(ctx, envelope, exp)
	}
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "error: provenance verification: %v\n", err)
		return ExitRuntimeError
	}
	candidate.Provenance = provRes

	if *osvEnabled {
		if identity.ExactVersion == "" {
			candidate.Vulnerabilities = vuln.Result{Status: vuln.StatusIncomplete, Explanation: "OSV requires an exact version"}
		} else if provider, pErr := vuln.NewOSVProvider(vuln.OSVOptions{Timeout: time.Duration(*timeoutMS) * time.Millisecond}); pErr == nil {
			res, qErr := provider.Query(ctx, *eco, identity.CanonicalName, identity.ExactVersion)
			if qErr != nil {
				res.Status = vuln.StatusUnavailable
				res.Explanation = qErr.Error()
			}
			candidate.Vulnerabilities = res
		} else {
			candidate.Vulnerabilities = vuln.Result{Status: vuln.StatusUnavailable, Explanation: pErr.Error()}
		}
	} else {
		candidate.Vulnerabilities = vuln.Result{Status: vuln.StatusUnavailable, Explanation: "OSV query not requested (--osv); absence of a query is not absence of vulnerabilities"}
	}

	decision := engine.Evaluate(candidate, time.Now())
	if *auditPath != "" {
		if err := appendAudit(*auditPath, audit.EventInput{
			SessionID: "cli-package-verify", ActionCategory: "supply_chain_package",
			TargetIdentity: identity.String(), PolicyVersion: engine.PolicyVersion(),
			Decision: allowedWord(decision.Allowed), ReasonCode: decision.PrimaryReason,
			Outcome: audit.OutcomePackageLookup, Mode: config.ModeGateway,
			Metadata: map[string]any{
				"registry": identity.RegistryID, "canonical_name": identity.CanonicalName,
				"version": identity.ExactVersion, "policy_digest": engine.PolicyDigest(),
				"artifact_verified": artifactVerifiedCount(candidate.Artifacts),
			},
		}); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "error: audit record failed: %v\n", err)
			return ExitRuntimeError
		}
	}

	report := map[string]any{
		"decision":      decision,
		"identity":      identity,
		"metadata":      meta,
		"provenance":    provRes,
		"vulnerability": candidate.Vulnerabilities,
		"artifacts":     candidate.Artifacts,
	}
	if *asJSON {
		code := writeJSON(ioCfg.Stdout, ioCfg.Stderr, report)
		if code != ExitOK {
			return code
		}
	} else {
		fmt.Fprintf(ioCfg.Stdout, "Decision: %s\nPrimaryReason: %s\nPolicyVersion: %s\nPackage: %s\nResolvedVersion: %s\nProvenance: %s\nVulnerabilities: %s\nVerifiedArtifacts: %d/%d\nExplanation: %s\n",
			allowedWord(decision.Allowed), decision.PrimaryReason, decision.PolicyVersion, identity.String(),
			identity.ExactVersion, provRes.Status, candidate.Vulnerabilities.Status,
			artifactVerifiedCount(candidate.Artifacts), len(candidate.Artifacts), decision.Explanation)
		if command == "explain" {
			for _, f := range decision.Failures {
				fmt.Fprintf(ioCfg.Stdout, "  failure %s: %s\n", f.Code, f.Message)
			}
		}
	}
	if !decision.Allowed {
		return ExitPolicyDenied
	}
	return ExitOK
}

func loadSupplyPolicyEngine(policyPath, cfgPath string) (*supplypolicy.Engine, error) {
	if policyPath != "" {
		p, err := supplypolicy.LoadFile(policyPath)
		if err != nil {
			return nil, err
		}
		return supplypolicy.New(p)
	}
	if cfgPath != "" {
		cfg, err := config.LoadFile(cfgPath)
		if err != nil {
			return nil, err
		}
		return supplypolicy.New(supplypolicy.FromConfig(cfg.SupplyChain))
	}
	return supplypolicy.New(supplypolicy.DefaultPolicy())
}

func registryArtifactEvidence(meta registry.PackageMetadata) []supplypolicy.ArtifactEvidence {
	out := make([]supplypolicy.ArtifactEvidence, 0, len(meta.Artifacts))
	for _, a := range meta.Artifacts {
		ev := supplypolicy.ArtifactEvidence{Filename: a.Filename, Kind: a.Kind, Size: a.Size, Attestation: a.Attestation}
		seen := map[string]struct{}{}
		for algo, hexValue := range a.Digests {
			d, err := artifact.ParseDigest(algo + ":" + hexValue)
			if err != nil {
				continue
			}
			if _, dup := seen[d.String()]; dup {
				continue
			}
			seen[d.String()] = struct{}{}
			ev.DeclaredDigests = append(ev.DeclaredDigests, d)
		}
		if a.Integrity != "" {
			if ds, err := artifact.ParseSRI(a.Integrity); err == nil {
				for _, d := range ds {
					if _, dup := seen[d.String()]; dup {
						continue
					}
					seen[d.String()] = struct{}{}
					ev.DeclaredDigests = append(ev.DeclaredDigests, d)
				}
			}
		}
		sortDigests(ev.DeclaredDigests)
		if len(ev.DeclaredDigests) == 0 {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func applyLocalArtifact(evidence []supplypolicy.ArtifactEvidence, path, storeDir string, maxBytes int64) error {
	var expected []artifact.Digest
	for _, ev := range evidence {
		expected = append(expected, ev.DeclaredDigests...)
	}
	if len(expected) == 0 {
		return artifact.ErrNoExpectedDigest
	}
	res, err := artifact.VerifyFile(path, artifact.Expected{Digests: expected, MaxBytes: maxBytes})
	if err != nil {
		return err
	}
	strongest, ok := res.Strongest()
	if !ok {
		return artifact.ErrNoExpectedDigest
	}
	for i := range evidence {
		for _, d := range evidence[i].DeclaredDigests {
			if d == strongest {
				evidence[i].VerifiedDigest = strongest.String()
				evidence[i].Size = res.Size
			}
		}
	}
	if storeDir != "" {
		st, err := artifact.Open(storeDir)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, _, err := st.Put(f, artifact.Expected{Digests: expected, MaxBytes: maxBytes}); err != nil {
			return err
		}
	}
	return nil
}

func artifactVerifiedCount(evidence []supplypolicy.ArtifactEvidence) int {
	n := 0
	for _, ev := range evidence {
		if ev.VerifiedDigest != "" {
			n++
		}
	}
	return n
}

func packageLookupExit(err error) int {
	switch {
	case errors.Is(err, registry.ErrPackageNotFound), errors.Is(err, registry.ErrVersionNotFound), errors.Is(err, registry.ErrInvalidPackageName):
		return ExitPolicyDenied
	default:
		return ExitRuntimeError
	}
}

func classifiedLookupError(err error) string {
	switch {
	case errors.Is(err, registry.ErrPackageNotFound):
		return supplypolicy.CodePackageNotFound
	case errors.Is(err, registry.ErrVersionNotFound):
		return supplypolicy.CodeVersionNotFound
	case errors.Is(err, registry.ErrInvalidResponse), errors.Is(err, registry.ErrRedirectBlocked):
		return supplypolicy.CodeMetadataIncomplete
	case errors.Is(err, registry.ErrInvalidPackageName):
		return supplypolicy.CodeIdentityAmbiguous
	default:
		return supplypolicy.CodeRegistryUnavailable
	}
}

func ageDays(now, ts time.Time) *int {
	days := int(now.Sub(ts.UTC()) / (24 * time.Hour))
	if days < 0 {
		days = 0
	}
	return &days
}

func digestMapString(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	keys := sortedKeys(m)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+":"+m[k])
	}
	return strings.Join(parts, ",")
}

func artifactBaseName(raw string) string {
	clean := strings.SplitN(raw, "?", 2)[0]
	return filepath.Base(clean)
}
