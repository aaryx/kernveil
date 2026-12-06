package provenance_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/provenance"
)

func buildKeyedDSSEEnvelope(t *testing.T, keyID string, priv ed25519.PrivateKey, subjectHex, predicateType, builderID, sourceRepo string) []byte {
	t.Helper()
	pred := map[string]any{
		"runDetails": map[string]any{
			"builder": map[string]any{"id": builderID},
		},
	}
	if sourceRepo != "" {
		pred["buildDefinition"] = map[string]any{
			"externalParameters": map[string]any{
				"source": sourceRepo,
			},
		}
	}
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": "pkg.whl", "digest": map[string]string{"sha256": subjectHex}}},
		"predicateType": predicateType,
		"predicate":     pred,
	}
	payload, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	payloadType := "application/vnd.in-toto+json"
	pae := []byte("DSSEv1 28 application/vnd.in-toto+json " + itoaM081(len(payload)) + " ")
	pae = append(pae, payload...)
	sig := ed25519.Sign(priv, pae)
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func itoaM081(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestPEP740_RejectsUnsignedOuterPublisherRepoSpoofing(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subjHex := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// Signed statement deliberately carries NO sourceRepo; attacker spoofs outer unsigned publisher.repository.
	env := buildKeyedDSSEEnvelope(t, "k1", priv, subjHex, "https://slsa.dev/provenance/v1", "https://github.com/actions/runner", "")
	pepDoc := map[string]any{
		"version": 1,
		"attestation_bundles": []map[string]any{
			{
				"publisher": map[string]string{
					"kind":       "GitHub",
					"repository": "https://github.com/trusted/org-repo",
				},
				"attestations": []json.RawMessage{
					mustMarshalM081(t, map[string]any{
						"version":  1,
						"envelope": json.RawMessage(env),
					}),
				},
			},
		},
	}
	rawPEP := mustMarshalM081(t, pepDoc)

	kp := &provenance.KeyedAttestationProvider{
		TrustedKeys: map[string]ed25519.PublicKey{"k1": pub},
	}
	res, err := kp.VerifyBundle(context.Background(), rawPEP, provenance.Expected{
		Digests:            []artifact.Digest{{Algorithm: "sha256", Hex: subjHex}},
		AllowedSourceRepos: []string{"https://github.com/trusted/org-repo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified {
		t.Fatalf("SECURITY BUG (D-081-02): VerifyBundle trusted unsigned outer PEP 740 publisher.repository to satisfy AllowedSourceRepos: %+v", res)
	}
	if res.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch, got %s (%s)", res.Status, res.Explanation)
	}
}

func TestTrustRootStore_AuthorizedSignedUpdatesAndAtomicRevoke(t *testing.T) {
	dir := t.TempDir()
	trBytes, err := os.ReadFile(filepath.Join("testdata", "sigstore_public_good_trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	store, err := provenance.OpenTrustRootStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	exp1 := now.Add(30 * 24 * time.Hour)

	if _, err := store.InitRootWithUpdater("sigstore-public-good", "pg-v1", trBytes, exp1, now, "pinned updater", pubHex); err != nil {
		t.Fatalf("InitRootWithUpdater failed: %v", err)
	}

	// 1. Unsigned UpdateRoot MUST be rejected fail-closed with ErrTrustRootUnauthorized.
	exp2 := now.Add(60 * 24 * time.Hour)
	if _, err := store.UpdateRoot("pg-v2-unauth", 2, trBytes, "", exp2, now, "unauthenticated attempt"); !errors.Is(err, provenance.ErrTrustRootUnauthorized) {
		t.Fatalf("expected ErrTrustRootUnauthorized for unsigned UpdateRoot on pinned store, got %v", err)
	}

	// 2. Signature by wrong key MUST be rejected.
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	badSig, err := provenance.SignRootUpdate(wrongPriv, "sigstore-public-good", "pg-v2-bad", 2, trBytes, exp2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateRootSigned("pg-v2-bad", 2, trBytes, "", exp2, now, "wrong signer", badSig); !errors.Is(err, provenance.ErrTrustRootUnauthorized) {
		t.Fatalf("expected ErrTrustRootUnauthorized for wrong-key signature, got %v", err)
	}

	// 3. Valid Ed25519ctx operator signature succeeds.
	goodSig, err := provenance.SignRootUpdate(priv, "sigstore-public-good", "pg-v2", 2, trBytes, exp2)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.UpdateRootSigned("pg-v2", 2, trBytes, "", exp2, now, "authorized update", goodSig)
	if err != nil {
		t.Fatalf("UpdateRootSigned failed: %v", err)
	}
	if rec.Version != 2 || store.Document().ActiveRootID != "pg-v2" {
		t.Fatalf("unexpected active root state after signed update: %+v", store.Document())
	}
}

func mustMarshalM081(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPEP740_MultiAttestationSelectsValidSecondEntry(t *testing.T) {
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	_, untrustedPriv, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	subjHex := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	envBad := buildKeyedDSSEEnvelope(t, "untrusted", untrustedPriv, subjHex, "https://slsa.dev/provenance/v1", "https://github.com/actions/runner", "https://github.com/trusted/repo")
	envWrongRepo := buildKeyedDSSEEnvelope(t, "k2", priv2, subjHex, "https://slsa.dev/provenance/v1", "https://github.com/actions/runner", "https://github.com/untrusted/fork")
	envGood := buildKeyedDSSEEnvelope(t, "k2", priv2, subjHex, "https://slsa.dev/provenance/v1", "https://github.com/actions/runner", "https://github.com/trusted/repo")

	pepDoc := map[string]any{
		"version": 1,
		"attestation_bundles": []map[string]any{
			{
				"publisher": map[string]string{"kind": "GitHub", "repository": "https://github.com/trusted/repo"},
				"attestations": []json.RawMessage{
					mustMarshalM081(t, map[string]any{"version": 1, "envelope": json.RawMessage(envBad)}),
					mustMarshalM081(t, map[string]any{"version": 1, "envelope": json.RawMessage(envWrongRepo)}),
					mustMarshalM081(t, map[string]any{"version": 1, "envelope": json.RawMessage(envGood)}),
				},
			},
		},
	}
	kp := &provenance.KeyedAttestationProvider{
		TrustedKeys: map[string]ed25519.PublicKey{"k1": pub1, "k2": pub2},
	}
	res, err := kp.VerifyBundle(context.Background(), mustMarshalM081(t, pepDoc), provenance.Expected{
		Digests:            []artifact.Digest{{Algorithm: "sha256", Hex: subjHex}},
		AllowedSourceRepos: []string{"https://github.com/trusted/repo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified || res.SourceRepo != "https://github.com/trusted/repo" {
		t.Fatalf("expected valid 3rd attestation to succeed, got %+v", res)
	}
}
