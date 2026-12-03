package provenance_test

import (
	"testing"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/provenance"
)

func FuzzVerifyBundle(f *testing.F) {
	f.Add([]byte(`{"version":1,"attestation_bundles":[]}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","dsseEnvelope":{"payloadType":"a","payload":"e30=","signatures":[{"keyid":"k","sig":"c2ln"}]}}`))
	f.Add([]byte(`not json`))
	prov := &provenance.KeyedAttestationProvider{}
	exp := provenance.Expected{
		Ecosystem: "pypi",
		Name:      "demo",
		Version:   "1.0.0",
		Digests:   []artifact.Digest{{Algorithm: artifact.AlgorithmSHA256, Hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := prov.VerifyBundle(t.Context(), data, exp)
		if err != nil {
			return
		}
		if res.Verified {
			t.Fatal("untrusted fuzz provider must never return Verified=true")
		}
	})
}
