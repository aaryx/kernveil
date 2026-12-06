package provenance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
)

func TestProvenance_M081_SigstoreFailClosedAndPEP740Edges(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	trStore, err := OpenTrustRootStore(tmp)
	if err != nil {
		t.Fatal(err)
	}

	realBundle, err := os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_SHA256SUMS.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. SigstoreProvider early fail-closed guards.
	sp := &SigstoreProvider{RootStore: trStore}
	for _, tc := range []struct {
		name   string
		prov   *SigstoreProvider
		raw    []byte
		exp    Expected
		status Status
	}{
		{"empty_raw", sp, nil, Expected{}, StatusAbsent},
		{"oversized_raw", &SigstoreProvider{RootStore: trStore, MaxEnvelopeBytes: 10}, []byte("0123456789abcdef"), Expected{}, StatusMalformed},
		{"malformed_json", sp, []byte("{bad"), Expected{}, StatusMalformed},
		{"nil_root_store", &SigstoreProvider{}, realBundle, Expected{}, StatusUnsupported},
		{"uninitialized_store", sp, realBundle, Expected{}, StatusUntrustedSigner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tc.prov.Verify(ctx, tc.raw, tc.exp)
			if err != nil || res.Status != tc.status {
				t.Fatalf("%s: got status=%s (%s) err=%v, want %s", tc.name, res.Status, res.Explanation, err, tc.status)
			}
		})
	}

	// 1b. With initialized TrustRootStore: empty digests, bad hex digest, missing OIDC/SAN policy, bad regex SAN -> StatusPolicyMismatch.
	rootBytes, err := os.ReadFile(filepath.Join("testdata", "sigstore_public_good_trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trStore.InitRoot("sigstore-public-good-v1", "pg-test", rootBytes, time.Now().UTC().Add(365*24*time.Hour), time.Now().UTC(), "test"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		exp  Expected
	}{
		{"no_digests", Expected{}},
		{"bad_hex_digest", Expected{Digests: []artifact.Digest{{Algorithm: "sha256", Hex: "zzzz"}}}},
		{"missing_oidc_san", Expected{Digests: []artifact.Digest{{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}}}},
		{"bad_regex_san", Expected{
			Digests:                []artifact.Digest{{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}},
			AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
			AllowedCertificateSANs: []string{"regex:[invalid"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := sp.Verify(ctx, realBundle, tc.exp)
			if err != nil || res.Status != StatusPolicyMismatch {
				t.Fatalf("%s: got status=%s (%s) err=%v, want %s", tc.name, res.Status, res.Explanation, err, StatusPolicyMismatch)
			}
		})
	}

	// Also test parseUntrustedSigstoreOrPEP740 PEP 740 wrapper bounds and non-bundle JSON.
	if _, err := parseUntrustedSigstoreOrPEP740([]byte(`{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub"},"attestations":[{"version":1,"envelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}}]}]}`)); err == nil {
		t.Fatal("expected malformed/absent error when PEP 740 has no valid sigstore bundle")
	}

	// 2. KeyedAttestationProvider.VerifyBundle: signed PEP 740 inner SourceRepo enforcement (outer repository empty).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subSum := sha256.Sum256([]byte("artifact-payload"))
	subHex := hex.EncodeToString(subSum[:])
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "pkg-1.0.0.tar.gz", "digest": map[string]string{"sha256": subHex}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": "https://slsa.dev/github-actions/v1",
				"externalParameters": map[string]any{
					"workflow": map[string]any{
						"repository": "https://github.com/other/repo",
						"ref":        "refs/tags/v1.0.0",
						"path":       ".github/workflows/release.yml",
					},
				},
			},
			"runDetails": map[string]any{
				"builder": map[string]any{"id": "https://github.com/actions/runner"},
			},
		},
	}
	stmtBytes, _ := json.Marshal(stmt)
	const payloadType = "application/vnd.in-toto+json"
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(stmtBytes)))
	pae = append(pae, stmtBytes...)
	sig := ed25519.Sign(priv, pae)
	env := dsseEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(stmtBytes),
		Signatures: []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		}{{KeyID: "k1", Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	envBytes, _ := json.Marshal(env)

	kp := &KeyedAttestationProvider{
		TrustedKeys: map[string]ed25519.PublicKey{"k1": pub},
	}
	// Wrapped PEP 740 with empty outer repository -> inner enforceSourceRepo catches mismatch -> StatusPolicyMismatch.
	wrapped := map[string]any{
		"version": 1,
		"attestation_bundles": []any{
			map[string]any{
				"publisher": map[string]any{"kind": "GitHub"},
				"attestations": []any{
					map[string]any{"version": 1, "envelope": json.RawMessage(envBytes)},
				},
			},
		},
	}
	wrappedRaw, _ := json.Marshal(wrapped)
	resW, err := kp.VerifyBundle(ctx, wrappedRaw, Expected{
		Digests:            []artifact.Digest{{Algorithm: "sha256", Hex: subHex}},
		AllowedSourceRepos: []string{"https://github.com/aaryx/kernveil"},
	})
	if err != nil || resW.Verified || resW.Status != StatusPolicyMismatch {
		t.Fatalf("expected wrapped PEP740 StatusPolicyMismatch on signed inner repo mismatch, got verified=%v status=%s (%s) err=%v", resW.Verified, resW.Status, resW.Explanation, err)
	}

	// Raw DSSE inside PEP740 attestations array (empty outer repository): match and mismatch.
	rawArr := map[string]any{
		"version": 1,
		"attestation_bundles": []any{
			map[string]any{
				"publisher":    map[string]any{"kind": "GitHub"},
				"attestations": []any{json.RawMessage(envBytes)},
			},
		},
	}
	rawArrBytes, _ := json.Marshal(rawArr)
	resMismatch, err := kp.VerifyBundle(ctx, rawArrBytes, Expected{
		Digests:            []artifact.Digest{{Algorithm: "sha256", Hex: subHex}},
		AllowedSourceRepos: []string{"https://github.com/aaryx/kernveil"},
	})
	if err != nil || resMismatch.Verified || resMismatch.Status != StatusPolicyMismatch {
		t.Fatalf("expected raw-att PEP740 StatusPolicyMismatch, got verified=%v status=%s err=%v", resMismatch.Verified, resMismatch.Status, err)
	}
	resMatch, err := kp.VerifyBundle(ctx, rawArrBytes, Expected{
		Digests:            []artifact.Digest{{Algorithm: "sha256", Hex: subHex}},
		AllowedSourceRepos: []string{"https://github.com/other/repo"},
	})
	if err != nil || !resMatch.Verified {
		t.Fatalf("expected raw-att PEP740 Verified when AllowedSourceRepos matches signed claim, got verified=%v status=%s (%s) err=%v", resMatch.Verified, resMatch.Status, resMatch.Explanation, err)
	}
	_ = strings.Contains(resMatch.Explanation, "")
}

func BenchmarkSigstoreVerifyRooted(b *testing.B) {
	trBytes, err := os.ReadFile(filepath.Join("testdata", "sigstore_public_good_trusted_root.json"))
	if err != nil {
		b.Fatal(err)
	}
	sumsBytes, err := os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_SHA256SUMS"))
	if err != nil {
		b.Fatal(err)
	}
	bundleBytes, err := os.ReadFile(filepath.Join("testdata", "v0.7.0-rc.1_SHA256SUMS.sigstore.json"))
	if err != nil {
		b.Fatal(err)
	}
	sumArr := sha256.Sum256(sumsBytes)
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	store, err := OpenTrustRootStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	if _, err := store.InitRoot("pg", "pg-v1", trBytes, now.Add(30*24*time.Hour), now, "bench"); err != nil {
		b.Fatal(err)
	}
	prov := &SigstoreProvider{RootStore: store, Now: func() time.Time { return now }}
	exp := Expected{
		Digests:                []artifact.Digest{{Algorithm: "sha256", Hex: hex.EncodeToString(sumArr[:])}},
		AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
		AllowedCertificateSANs: []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r, verr := prov.Verify(context.Background(), bundleBytes, exp)
		if verr != nil || !r.Verified {
			b.Fatalf("expected verified bundle in benchmark, got %+v err=%v", r, verr)
		}
	}
}
