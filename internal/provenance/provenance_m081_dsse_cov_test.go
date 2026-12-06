package provenance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/artifact"
)

func TestProvenance_M081_KeyedDSSEValidationBoundaries(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kp := &KeyedAttestationProvider{
		TrustedKeys:      map[string]ed25519.PublicKey{"k1": pub},
		MaxEnvelopeBytes: 256,
	}
	exp := Expected{
		Digests: []artifact.Digest{{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}},
	}

	// Oversized envelope.
	if res, err := kp.Verify(ctx, []byte(strings.Repeat("x", 300)), exp); err != nil || res.Status != StatusMalformed {
		t.Fatalf("expected StatusMalformed for oversized envelope, got %s (%v)", res.Status, err)
	}
	// Bad base64 payload.
	badB64 := `{"payloadType":"application/vnd.in-toto+json","payload":"!!!not-b64!!!","signatures":[{"keyid":"k1","sig":"AA=="}]}`
	if res, err := kp.Verify(ctx, []byte(badB64), exp); err != nil || res.Status != StatusMalformed {
		t.Fatalf("expected StatusMalformed on invalid base64 payload, got %s (%v)", res.Status, err)
	}
	// Empty decoded payload.
	emptyPay := `{"payloadType":"application/vnd.in-toto+json","payload":"","signatures":[{"keyid":"k1","sig":"AA=="}]}`
	if res, err := kp.Verify(ctx, []byte(emptyPay), exp); err != nil || res.Status != StatusMalformed {
		t.Fatalf("expected StatusMalformed on empty decoded payload, got %s (%v)", res.Status, err)
	}

	// Signed invalid JSON / wrong _type / empty subject.
	signRaw := func(raw []byte) []byte {
		const pt = "application/vnd.in-toto+json"
		pae := append([]byte("DSSEv1 28 application/vnd.in-toto+json "+string(rune('0'+len(raw)/10))+""), raw...)
		_ = pae
		sum := sha256.Sum256(raw)
		_ = sum
		b, _ := json.Marshal(dsseEnvelope{
			PayloadType: pt,
			Payload:     base64.StdEncoding.EncodeToString(raw),
			Signatures: []struct {
				KeyID string `json:"keyid"`
				Sig   string `json:"sig"`
			}{{KeyID: "k1", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, preAuthEncoding(pt, raw)))}},
		})
		return b
	}
	if res, err := kp.Verify(ctx, signRaw([]byte("{bad-stmt")), exp); err != nil || res.Status != StatusMalformed {
		t.Fatalf("expected StatusMalformed on invalid JSON statement, got %s (%v)", res.Status, err)
	}
	if res, err := kp.Verify(ctx, signRaw([]byte(`{"_type":"wrong","predicateType":"x","subject":[]}`)), exp); err != nil || res.Status != StatusMalformed {
		t.Fatalf("expected StatusMalformed on wrong statement _type, got %s (%v)", res.Status, err)
	}
	if res, err := kp.Verify(ctx, signRaw([]byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"x","subject":[]}`)), exp); err != nil || res.Status != StatusMalformed {
		t.Fatalf("expected StatusMalformed on empty statement subject, got %s (%v)", res.Status, err)
	}
	// Verify valid signature but missing subject digest algorithm -> StatusSubjectMismatch / StatusMalformed.
	noAlg := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"x","digest":{"sha1":"deadbeef"}}]}`
	if res, err := kp.Verify(ctx, signRaw([]byte(noAlg)), exp); err != nil || res.Verified {
		t.Fatalf("expected failure when only weak digest present, got %s (%v)", res.Status, err)
	}
	_ = hex.EncodeToString(nil)
}
