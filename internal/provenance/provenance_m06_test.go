package provenance_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/provenance"
)

func TestPEP740AndSLSAV1Bundles(t *testing.T) {
	prov, priv := newProvider(t, []string{"https://slsa.dev/provenance/v1"}, []string{"https://github.com/actions/runner"})
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("c", 64)}

	slsaStmt, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": "https://slsa.dev/provenance/v1",
		"subject": []map[string]any{{
			"name":   "wheel-1.0.0-py3-none-any.whl",
			"digest": map[string]string{"sha256": digest.Hex},
		}},
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
				"externalParameters": map[string]any{
					"workflow": map[string]string{
						"repository": "https://github.com/aaryx/kernveil",
						"path":       ".github/workflows/release.yml",
					},
				},
			},
			"runDetails": map[string]any{
				"builder": map[string]string{"id": "https://github.com/actions/runner"},
			},
		},
	})
	dsseRaw := envelope(t, slsaStmt, "test-key", priv)

	// 1. Keyed PEP 740 wrapper verifies and enforces source repo.
	pepDoc, _ := json.Marshal(map[string]any{
		"version": 1,
		"attestation_bundles": []map[string]any{{
			"publisher": map[string]string{
				"kind":       "GitHub",
				"repository": "https://github.com/aaryx/kernveil",
			},
			"attestations": []json.RawMessage{
				mustJSON(map[string]any{"version": 1, "envelope": json.RawMessage(dsseRaw)}),
			},
		}},
	})

	exp := expected(digest)
	exp.AllowedSourceRepos = []string{"https://github.com/aaryx/kernveil"}
	res, err := prov.VerifyBundle(t.Context(), pepDoc, exp)
	if err != nil {
		t.Fatalf("VerifyBundle PEP 740: %v", err)
	}
	if !res.Verified || res.Status != provenance.StatusVerified || res.SourceRepo != "https://github.com/aaryx/kernveil" {
		t.Fatalf("expected verified PEP 740 keyed bundle, got %+v", res)
	}

	// 2. Source repository policy mismatch fails closed.
	expWrongRepo := exp
	expWrongRepo.AllowedSourceRepos = []string{"https://github.com/other/repo"}
	resMismatch, err := prov.VerifyBundle(t.Context(), pepDoc, expWrongRepo)
	if err != nil || resMismatch.Verified || resMismatch.Status != provenance.StatusPolicyMismatch {
		t.Fatalf("expected StatusPolicyMismatch for disallowed repo, got %+v err=%v", resMismatch, err)
	}

	// 3. Fulcio/Sigstore OIDC bundle without local Sigstore trust roots MUST fail closed (StatusUnsupported), NEVER fake verified.
	sigstoreBundle, _ := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"tlogEntries": []any{}},
		"dsseEnvelope":         json.RawMessage(dsseRaw),
	})
	resSigstore, err := prov.VerifyBundle(t.Context(), sigstoreBundle, exp)
	if err != nil || resSigstore.Verified || resSigstore.Status != provenance.StatusUnsupported {
		t.Fatalf("expected fail-closed StatusUnsupported for unrooted Sigstore OIDC bundle, got %+v err=%v", resSigstore, err)
	}

	// 4. Tampered subject digest inside Sigstore bundle still flags StatusSubjectMismatch cleanly.
	otherDigest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("d", 64)}
	resWrongDigest, err := prov.VerifyBundle(t.Context(), sigstoreBundle, expected(otherDigest))
	if err != nil || resWrongDigest.Verified || resWrongDigest.Status != provenance.StatusSubjectMismatch {
		t.Fatalf("expected StatusSubjectMismatch on Sigstore bundle digest mismatch, got %+v err=%v", resWrongDigest, err)
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
