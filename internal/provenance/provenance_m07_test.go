package provenance_test

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/provenance"
)

func TestPEP740MalformedBoundAndFallbackPaths(t *testing.T) {
	prov, priv := newProvider(t, []string{"https://slsa.dev/provenance/v1"}, []string{"https://github.com/actions/runner"})
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("e", 64)}

	// 1. Unsupported PEP 740 version / empty attestation_bundles
	for _, payload := range []string{
		`{"version":2,"attestation_bundles":[{"attestations":[]}]}`,
		`{"version":1,"attestation_bundles":[]}`,
		`not-json`,
	} {
		res, err := prov.VerifyBundle(t.Context(), []byte(payload), expected(digest))
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", payload, err)
		}
		if res.Verified || res.Status != provenance.StatusMalformed {
			t.Fatalf("expected StatusMalformed for %s, got %+v", payload, res)
		}
	}

	// 2. Excess bundles (>16) fails closed with StatusMalformed
	tooMany := make([]map[string]any, 17)
	for i := range tooMany {
		tooMany[i] = map[string]any{"attestations": []any{}}
	}
	rawTooMany, _ := json.Marshal(map[string]any{"version": 1, "attestation_bundles": tooMany})
	resTooMany, err := prov.VerifyBundle(t.Context(), rawTooMany, expected(digest))
	if err != nil || resTooMany.Status != provenance.StatusMalformed {
		t.Fatalf("expected StatusMalformed for >16 bundles, got %+v err=%v", resTooMany, err)
	}

	// 3. Raw DSSE fallback inside attestations array + Fulcio verificationMaterial -> StatusUnsupported when untrusted signer
	stmt, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": "https://slsa.dev/provenance/v1",
		"subject": []map[string]any{{
			"name":   "pkg.whl",
			"digest": map[string]string{"sha256": digest.Hex},
		}},
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":          "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
				"externalParameters": map[string]any{"workflow": map[string]string{"repository": "https://github.com/aaryx/kernveil"}},
			},
			"runDetails": map[string]any{"builder": map[string]string{"id": "https://github.com/actions/runner"}},
		},
	})
	dsse := envelope(t, stmt, "other-untrusted-key", priv)
	fulcioPEP, _ := json.Marshal(map[string]any{
		"version": 1,
		"attestation_bundles": []map[string]any{{
			"publisher": map[string]string{"kind": "GitHub", "repository": "https://github.com/aaryx/kernveil"},
			"attestations": []map[string]any{{
				"version":               1,
				"verification_material": map[string]any{"certificate": "opaque"},
				"envelope":              json.RawMessage(dsse),
			}},
		}},
	})
	resFulcio, err := prov.VerifyBundle(t.Context(), fulcioPEP, expected(digest))
	if err != nil || resFulcio.Verified || resFulcio.Status != provenance.StatusUnsupported {
		t.Fatalf("expected StatusUnsupported for unrooted Fulcio PEP740 bundle, got %+v err=%v", resFulcio, err)
	}

	// 4. Raw DSSE envelope directly inside attestations verifies with trusted key
	validDSSE := envelope(t, stmt, "test-key", priv)
	rawFallbackPEP, _ := json.Marshal(map[string]any{
		"version": 1,
		"attestation_bundles": []map[string]any{{
			"publisher":    map[string]string{"kind": "GitHub", "repository": "https://github.com/aaryx/kernveil"},
			"attestations": []json.RawMessage{json.RawMessage(validDSSE)},
		}},
	})
	_ = sha256.New()
	resFallback, err := prov.VerifyBundle(t.Context(), rawFallbackPEP, expected(digest))
	if err != nil || !resFallback.Verified || resFallback.Status != provenance.StatusVerified {
		t.Fatalf("expected verified fallback PEP740 raw DSSE, got %+v err=%v", resFallback, err)
	}
}
