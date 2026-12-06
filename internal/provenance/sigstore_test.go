package provenance_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/provenance"
)

func loadRealSigstoreFixtures(t *testing.T) (trustedRootJSON, blobData, bundleJSON []byte, blobDigest artifact.Digest) {
	t.Helper()
	var err error
	trustedRootJSON, err = os.ReadFile(filepath.Join("testdata", "sigstore_public_good_trusted_root.json"))
	if err != nil {
		t.Fatalf("read trusted_root fixture: %v", err)
	}
	blobData, err = os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_SHA256SUMS"))
	if err != nil {
		t.Fatalf("read SHA256SUMS fixture: %v", err)
	}
	bundleJSON, err = os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_SHA256SUMS.sigstore.json"))
	if err != nil {
		t.Fatalf("read sigstore bundle fixture: %v", err)
	}
	sum := sha256.Sum256(blobData)
	blobDigest = artifact.Digest{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}
	return trustedRootJSON, blobData, bundleJSON, blobDigest
}

func TestSigstoreRootedRealBundleVerificationAndNegativeMatrix(t *testing.T) {
	trustedRootJSON, _, bundleJSON, blobDigest := loadRealSigstoreFixtures(t)
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)

	store, err := provenance.OpenTrustRootStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitRoot("sigstore-public-good", "pg-v1", trustedRootJSON, now.Add(30*24*time.Hour), now, "official public good TUF snapshot"); err != nil {
		t.Fatalf("InitRoot: %v", err)
	}

	prov := &provenance.SigstoreProvider{
		RootStore:                 store,
		Now:                       func() time.Time { return now },
		RequireGitHubHostedRunner: true,
	}

	validExpected := provenance.Expected{
		Ecosystem:              "github-release",
		Name:                   "kernveil",
		Version:                "v0.7.0-rc.1",
		Digests:                []artifact.Digest{blobDigest},
		AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
		AllowedCertificateSANs: []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
		AllowedSourceRepos:     []string{"https://github.com/aaryx/kernveil"},
		AllowedWorkflows:       []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
	}

	// 1. Valid real v0.7.0-rc.1 Fulcio/Rekor OIDC bundle passes cleanly offline against pinned root.
	res, err := prov.Verify(context.Background(), bundleJSON, validExpected)
	if err != nil {
		t.Fatalf("Verify real bundle err: %v", err)
	}
	if !res.Verified || res.Status != provenance.StatusVerified {
		t.Fatalf("expected verified real sigstore bundle, got %+v", res)
	}

	// 2. Wrong artifact digest must fail closed.
	wrongDigestExp := validExpected
	wrongDigestExp.Digests = []artifact.Digest{{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}}
	if r, _ := prov.Verify(context.Background(), bundleJSON, wrongDigestExp); r.Verified {
		t.Fatalf("expected failure on wrong artifact digest, got %+v", r)
	}

	// 3. Wrong OIDC issuer must fail closed.
	wrongIssuerExp := validExpected
	wrongIssuerExp.AllowedOIDCIssuers = []string{"https://accounts.google.com"}
	if r, _ := prov.Verify(context.Background(), bundleJSON, wrongIssuerExp); r.Verified || r.Status != provenance.StatusUntrustedSigner {
		t.Fatalf("expected StatusUntrustedSigner for wrong issuer, got %+v", r)
	}

	// 4. Wrong publisher SAN identity must fail closed.
	wrongSANExp := validExpected
	wrongSANExp.AllowedCertificateSANs = []string{"https://github.com/attacker/evil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"}
	if r, _ := prov.Verify(context.Background(), bundleJSON, wrongSANExp); r.Verified || r.Status != provenance.StatusUntrustedSigner {
		t.Fatalf("expected StatusUntrustedSigner for wrong SAN, got %+v", r)
	}

	// 5. Cryptographically valid bundle violating AllowedSourceRepos or AllowedWorkflows policy fails closed (StatusPolicyMismatch).
	wrongRepoExp := validExpected
	wrongRepoExp.AllowedSourceRepos = []string{"https://github.com/other/repo"}
	if r, _ := prov.Verify(context.Background(), bundleJSON, wrongRepoExp); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for wrong source repo, got %+v", r)
	}
	wrongWfExp := validExpected
	wrongWfExp.AllowedWorkflows = []string{"https://github.com/aaryx/kernveil/.github/workflows/other.yml"}
	if r, _ := prov.Verify(context.Background(), bundleJSON, wrongWfExp); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for wrong workflow, got %+v", r)
	}

	// 6. Omitting required OIDC identity fails closed (never permits anonymous cert verification).
	missingIDExp := validExpected
	missingIDExp.AllowedOIDCIssuers = nil
	missingIDExp.AllowedCertificateSANs = nil
	if r, _ := prov.Verify(context.Background(), bundleJSON, missingIDExp); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch when issuer/SAN omitted, got %+v", r)
	}

	// 7. KeyedAttestationProvider.VerifyBundle delegates cleanly when wired with RootStore, else StatusUnsupported.
	kapRooted := &provenance.KeyedAttestationProvider{Sigstore: prov}
	if r, _ := kapRooted.VerifyBundle(context.Background(), bundleJSON, validExpected); !r.Verified || r.Status != provenance.StatusVerified {
		t.Fatalf("expected KeyedAttestationProvider.VerifyBundle with rooted Sigstore to succeed, got %+v", r)
	}
	provNoRoot := &provenance.SigstoreProvider{}
	if r, _ := provNoRoot.Verify(context.Background(), bundleJSON, validExpected); r.Verified || r.Status != provenance.StatusUnsupported {
		t.Fatalf("expected StatusUnsupported with nil RootStore, got %+v", r)
	}
}

func TestTrustRootLifecycleRotationRollbackStalenessAndRevocation(t *testing.T) {
	trustedRootJSON, _, bundleJSON, blobDigest := loadRealSigstoreFixtures(t)
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	rootDir := t.TempDir()

	store, err := provenance.OpenTrustRootStore(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if store.Dir() != rootDir {
		t.Fatalf("Dir mismatch")
	}

	// Reject corrupt trusted root JSON on init.
	if _, err := store.InitRoot("pg", "r1", []byte("{bad"), now.Add(time.Hour), now, ""); !errors.Is(err, provenance.ErrTrustRootCorrupt) {
		t.Fatalf("expected ErrTrustRootCorrupt on bad json, got %v", err)
	}
	// Reject already-expired root on init.
	if _, err := store.InitRoot("pg", "r1", trustedRootJSON, now.Add(-time.Second), now, ""); !errors.Is(err, provenance.ErrTrustRootStale) {
		t.Fatalf("expected ErrTrustRootStale on expired init, got %v", err)
	}

	rec1, err := store.InitRoot("pg", "pg-v1", trustedRootJSON, now.Add(48*time.Hour), now, "initial root")
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}

	// Reject version rollback / reuse / bad SHA-256 on UpdateRoot.
	if _, err := store.UpdateRoot("pg-v2", 1, trustedRootJSON, rec1.SHA256, now.Add(72*time.Hour), now, ""); !errors.Is(err, provenance.ErrTrustRootRollback) {
		t.Fatalf("expected ErrTrustRootRollback on v1->v1 update, got %v", err)
	}
	if _, err := store.UpdateRoot("pg-v2", 2, trustedRootJSON, strings.Repeat("0", 64), now.Add(72*time.Hour), now, ""); !errors.Is(err, provenance.ErrTrustRootCorrupt) {
		t.Fatalf("expected ErrTrustRootCorrupt on sha256 mismatch, got %v", err)
	}

	// Valid monotonic update marks pg-v1 ROTATED and activates pg-v2.
	if _, err := store.UpdateRoot("pg-v2", 2, trustedRootJSON, rec1.SHA256, now.Add(72*time.Hour), now, "rotated v2"); err != nil {
		t.Fatalf("UpdateRoot v2: %v", err)
	}

	// Active root fails closed once expired unless historical root ID explicitly specified for audit.
	provFuture := &provenance.SigstoreProvider{
		RootStore: store,
		Now:       func() time.Time { return now.Add(96 * time.Hour) },
	}
	exp := provenance.Expected{
		Digests:                []artifact.Digest{blobDigest},
		AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
		AllowedCertificateSANs: []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
	}
	if r, _ := provFuture.Verify(context.Background(), bundleJSON, exp); r.Verified || r.Status != provenance.StatusUntrustedSigner {
		t.Fatalf("expected expired root to fail closed, got %+v", r)
	}
	provHistorical := &provenance.SigstoreProvider{
		RootStore:             store,
		Now:                   func() time.Time { return now.Add(96 * time.Hour) },
		AllowHistoricalRootID: "pg-v1",
	}
	if r, _ := provHistorical.Verify(context.Background(), bundleJSON, exp); !r.Verified {
		t.Fatalf("expected explicit rotated historical root audit to pass, got %+v", r)
	}

	// Revoking pg-v2 fails active verification immediately AND revoking historical fails even audit mode.
	if err := store.RevokeRoot("pg-v2", provenance.RootStatusRevoked, now); err != nil {
		t.Fatalf("RevokeRoot pg-v2: %v", err)
	}
	provActive := &provenance.SigstoreProvider{RootStore: store, Now: func() time.Time { return now }}
	if r, _ := provActive.Verify(context.Background(), bundleJSON, exp); r.Verified {
		t.Fatalf("expected revoked active root to fail closed, got %+v", r)
	}
	if err := store.RevokeRoot("pg-v1", provenance.RootStatusRevoked, now); err != nil {
		t.Fatal(err)
	}
	if r, _ := provHistorical.Verify(context.Background(), bundleJSON, exp); r.Verified {
		t.Fatalf("expected revoked historical root to fail closed, got %+v", r)
	}

	// Corrupted on-disk manifest fails closed upon reload.
	_ = os.WriteFile(filepath.Join(rootDir, "trustroots.json"), []byte(`{"schema_version":99}`), 0o600)
	if _, err := provenance.OpenTrustRootStore(rootDir); !errors.Is(err, provenance.ErrTrustRootCorrupt) {
		t.Fatalf("expected ErrTrustRootCorrupt on unsupported schema version, got %v", err)
	}
}

func TestSigstoreRootedSLSADSSEAndPEP740Wrapper(t *testing.T) {
	trustedRootJSON, _, _, _ := loadRealSigstoreFixtures(t)
	slsaBundle, err := os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_windows_slsa.sigstore.json"))
	if err != nil {
		t.Fatalf("read slsa bundle: %v", err)
	}

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	store, err := provenance.OpenTrustRootStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitRoot("sigstore-public-good", "pg-v1", trustedRootJSON, now.Add(30*24*time.Hour), now, "public-good"); err != nil {
		t.Fatal(err)
	}
	prov := &provenance.SigstoreProvider{
		RootStore:                 store,
		Now:                       func() time.Time { return now },
		RequireGitHubHostedRunner: true,
	}

	winZipDigest := artifact.Digest{
		Algorithm: "sha256",
		Hex:       "4536ce7b3ea0e714fd973f6c79240d1d171e56dd592c263fc21d62d216d010cf",
	}
	exp := provenance.Expected{
		Digests:                []artifact.Digest{winZipDigest},
		PredicateTypes:         []string{"https://slsa.dev/provenance/v1"},
		AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
		AllowedCertificateSANs: []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
		AllowedSourceRepos:     []string{"https://github.com/aaryx/kernveil"},
		AllowedWorkflows:       []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
	}

	// 1. Direct GitHub SLSA Build Provenance v1 DSSE Sigstore bundle passes offline rooted verification.
	res, err := prov.Verify(context.Background(), slsaBundle, exp)
	if err != nil {
		t.Fatalf("Verify real SLSA DSSE bundle err: %v", err)
	}
	if !res.Verified || res.Status != provenance.StatusVerified || res.PredicateType != "https://slsa.dev/provenance/v1" {
		t.Fatalf("expected verified SLSA v1 DSSE bundle, got %+v", res)
	}

	// 2. Policy predicate restriction rejects cryptographically valid bundle cleanly (StatusPolicyMismatch).
	unsupportedPred := exp
	unsupportedPred.PredicateTypes = []string{"https://slsa.dev/provenance/v0.2"}
	if r, _ := prov.Verify(context.Background(), slsaBundle, unsupportedPred); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for wrong predicate type, got %+v", r)
	}

	// 2b. Builder / SourceRepo / Workflow policy mismatches fail closed cleanly.
	badBuilder := exp
	badBuilder.BuilderIDs = []string{"https://evil.example/builder"}
	if r, _ := prov.Verify(context.Background(), slsaBundle, badBuilder); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for wrong builder, got %+v", r)
	}
	badRepo := exp
	badRepo.AllowedSourceRepos = []string{"https://github.com/evil/other"}
	if r, _ := prov.Verify(context.Background(), slsaBundle, badRepo); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for wrong source repo, got %+v", r)
	}
	badWorkflow := exp
	badWorkflow.AllowedWorkflows = []string{"https://github.com/aaryx/kernveil/.github/workflows/other.yml"}
	if r, _ := prov.Verify(context.Background(), slsaBundle, badWorkflow); r.Verified || r.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for wrong workflow, got %+v", r)
	}

	// 3. Wrap real verificationMaterial + dsseEnvelope in PEP 740 v1 JSON and verify end-to-end.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(slsaBundle, &rawMap); err != nil {
		t.Fatal(err)
	}
	pepBytes, err := json.Marshal(map[string]any{
		"version": 1,
		"attestation_bundles": []map[string]any{{
			"publisher": map[string]string{
				"kind":       "GitHub",
				"repository": "https://github.com/aaryx/kernveil",
			},
			"attestations": []map[string]any{{
				"version":               1,
				"verification_material": rawMap["verificationMaterial"],
				"envelope":              rawMap["dsseEnvelope"],
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pepRes, err := prov.Verify(context.Background(), pepBytes, exp)
	if err != nil || !pepRes.Verified || pepRes.Status != provenance.StatusVerified {
		t.Fatalf("expected verified PEP 740 Fulcio bundle, got %+v err=%v", pepRes, err)
	}
}

func FuzzVerifySigstoreRooted(f *testing.F) {
	_, _, bundleJSON, _ := func() ([]byte, []byte, []byte, artifact.Digest) {
		b, _ := os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_SHA256SUMS.sigstore.json"))
		return nil, nil, b, artifact.Digest{}
	}()
	if len(bundleJSON) > 0 {
		f.Add(bundleJSON)
	}
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	f.Add([]byte(`{"version":1,"attestation_bundles":[]}`))

	trBytes, _ := os.ReadFile(filepath.Join("testdata", "sigstore_public_good_trusted_root.json"))
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	store, _ := provenance.OpenTrustRootStore(f.TempDir())
	if len(trBytes) > 0 {
		_, _ = store.InitRoot("pg", "pg-v1", trBytes, now.Add(30*24*time.Hour), now, "")
	}
	prov := &provenance.SigstoreProvider{RootStore: store, Now: func() time.Time { return now }}
	exp := provenance.Expected{
		Digests:                []artifact.Digest{{Algorithm: "sha256", Hex: strings.Repeat("b", 64)}},
		AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
		AllowedCertificateSANs: []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := prov.Verify(context.Background(), data, exp)
		if err != nil {
			t.Fatalf("Verify should not error on malformed fuzz bytes: %v", err)
		}
		if res.Verified {
			t.Fatalf("fuzzed input unexpectedly verified against fixed bogus digest: %+v", res)
		}
	})
}
