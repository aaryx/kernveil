package provenance_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/provenance"
)

func newProvider(t testing.TB, allowedPredicates, allowedBuilders []string) (*provenance.KeyedAttestationProvider, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &provenance.KeyedAttestationProvider{
		TrustedKeys:           map[string]ed25519.PublicKey{"test-key": pub},
		AllowedPredicateTypes: allowedPredicates,
		AllowedBuilders:       allowedBuilders,
	}, priv
}

func statement(predicateType, builder, digestAlgo, digestHex string) []byte {
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": predicateType,
		"subject": []map[string]any{{
			"name":   "artifact.tgz",
			"digest": map[string]string{digestAlgo: digestHex},
		}},
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":          "https://kernveil.dev/build/v1",
				"externalParameters": map[string]string{"builderId": builder},
			},
		},
	}
	data, _ := json.Marshal(stmt)
	return data
}

func envelope(t testing.TB, payload []byte, keyID string, priv ed25519.PrivateKey) []byte {
	t.Helper()
	const payloadType = "application/vnd.in-toto+json"
	pae := []byte("DSSEv1 " + itoa(len(payloadType)) + " " + payloadType + " " + itoa(len(payload)) + " " + string(payload))
	sig := ed25519.Sign(priv, pae)
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	}
	data, _ := json.Marshal(env)
	return data
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func expected(digest artifact.Digest) provenance.Expected {
	return provenance.Expected{
		Ecosystem: "npm", Name: "pkg", Version: "1.0.0",
		Digests: []artifact.Digest{digest},
	}
}

func TestKeyedAttestationVerifiesTrustedSubjectBoundStatement(t *testing.T) {
	prov, priv := newProvider(t, []string{"https://slsa.dev/provenance/v1"}, []string{"https://builder.example"})
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	payload := statement("https://slsa.dev/provenance/v1", "https://builder.example", "sha256", digest.Hex)
	env := envelope(t, payload, "test-key", priv)

	res, err := prov.Verify(t.Context(), env, expected(digest))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Status != provenance.StatusVerified || !res.Verified {
		t.Fatalf("expected verified provenance, got %+v", res)
	}
	if res.SignerID != "test-key" || res.BuilderID != "https://builder.example" || res.SubjectDigest != digest.String() {
		t.Fatalf("missing verification evidence: %+v", res)
	}
}

func TestKeyedAttestationRejectsEveryFailureMode(t *testing.T) {
	prov, priv := newProvider(t, []string{"https://slsa.dev/provenance/v1"}, nil)
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	payload := statement("https://slsa.dev/provenance/v1", "builder", "sha256", digest.Hex)
	good := envelope(t, payload, "test-key", priv)

	if res, _ := prov.Verify(t.Context(), nil, expected(digest)); res.Status != provenance.StatusAbsent {
		t.Fatalf("expected absent, got %+v", res)
	}
	if res, _ := prov.Verify(t.Context(), []byte("{"), expected(digest)); res.Status != provenance.StatusMalformed {
		t.Fatalf("expected malformed, got %+v", res)
	}
	if res, _ := prov.Verify(t.Context(), good, provenance.Expected{}); res.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected digest policy mismatch, got %+v", res)
	}
	if res, _ := prov.Verify(t.Context(), envelope(t, payload, "unknown", priv), expected(digest)); res.Status != provenance.StatusUntrustedSigner {
		t.Fatalf("expected untrusted signer, got %+v", res)
	}

	// Bad signature: same trusted key id, tampered payload.
	tamperedPayload := statement("https://slsa.dev/provenance/v1", "builder", "sha256", strings.Repeat("b", 64))
	tamperedEnv := envelope(t, tamperedPayload, "test-key", priv)
	var envMap map[string]any
	_ = json.Unmarshal(tamperedEnv, &envMap)
	envMap["payload"] = base64.StdEncoding.EncodeToString(payload) // restore a different payload
	badEnv, _ := json.Marshal(envMap)
	if res, _ := prov.Verify(t.Context(), badEnv, expected(digest)); res.Status != provenance.StatusInvalidSignature {
		t.Fatalf("expected invalid signature, got %+v", res)
	}

	// Subject digest mismatch with a perfectly valid signature.
	wrong := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("c", 64)}
	if res, _ := prov.Verify(t.Context(), good, expected(wrong)); res.Status != provenance.StatusSubjectMismatch {
		t.Fatalf("expected subject mismatch, got %+v", res)
	}

	// Predicate policy mismatch.
	provStrict, priv2 := newProvider(t, []string{"https://example.test/other"}, nil)
	if res, _ := provStrict.Verify(t.Context(), envelope(t, payload, "test-key", priv2), expected(digest)); res.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected predicate policy mismatch, got %+v", res)
	}

	// No trusted keys is fail-closed.
	empty := &provenance.KeyedAttestationProvider{}
	if res, _ := empty.Verify(t.Context(), good, expected(digest)); res.Status != provenance.StatusUntrustedSigner {
		t.Fatalf("expected empty trust root rejection, got %+v", res)
	}
}

func TestUnsupportedProviderNeverVerifies(t *testing.T) {
	var p provenance.Provider = provenance.UnsupportedProvider{}
	if p.ID() == "" {
		t.Fatal("provider must have an ID")
	}
	res, err := p.Verify(t.Context(), []byte("anything"), provenance.Expected{})
	if err != nil {
		t.Fatalf("unsupported provider must not error: %v", err)
	}
	if res.Verified || res.Status != provenance.StatusUnsupported {
		t.Fatalf("unsupported provider must fail closed: %+v", res)
	}
	res, _ = p.Verify(t.Context(), nil, provenance.Expected{})
	if res.Status != provenance.StatusAbsent {
		t.Fatalf("expected absent status, got %+v", res)
	}
}

func FuzzVerifyEnvelope(f *testing.F) {
	prov, priv := newProvider(f, nil, nil)
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	payload := statement("https://slsa.dev/provenance/v1", "builder", "sha256", digest.Hex)
	f.Add(envelope(f, payload, "test-key", priv))
	f.Add([]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"","signatures":[]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := prov.Verify(context.Background(), data, expected(digest))
		if err != nil {
			t.Fatalf("verification must classify, not error: %v", err)
		}
		if res.Verified && res.Status != provenance.StatusVerified {
			t.Fatalf("inconsistent verification result: %+v", res)
		}
	})
}

func TestParseTrustedKeyHex(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := provenance.ParseTrustedKeyHex("k1", hex.EncodeToString(pub))
	if err != nil || id != "k1" || len(key) != ed25519.PublicKeySize {
		t.Fatalf("unexpected key parse: %v %s %d", err, id, len(key))
	}
	if _, _, err := provenance.ParseTrustedKeyHex("k1", "zz"); err == nil {
		t.Fatal("expected invalid hex rejection")
	}
}
