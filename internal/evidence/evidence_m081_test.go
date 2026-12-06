package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEvidence_M081_ValidationPathTraversalAndSecretGuards(t *testing.T) {
	if !ValidScope(ScopeCompleteJournal) || !ValidScope(ScopeVerifiedPrefix) || !ValidScope(ScopeSelectedEvents) || !ValidScope(ScopePartialReconstruction) || ValidScope("OTHER") {
		t.Fatal("ValidScope classification mismatch")
	}
	for _, badPath := range []string{"", `sub\file.json`, "/abs/file.json", "../escape.json", "sub/../x.json", "keys/id.key.json", "a\x00b"} {
		if validBundleRelPath(badPath) {
			t.Errorf("validBundleRelPath accepted unsafe path %q", badPath)
		}
	}
	if !validBundleRelPath("evidence/report.json") {
		t.Fatal("expected clean relative path to be allowed")
	}
	for _, secret := range []string{`{"seed_b64":"secret"}`, "-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN " + "EC PRIVATE KEY-----", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"} {
		if !containsPrivateMaterial([]byte(secret)) {
			t.Errorf("containsPrivateMaterial missed %q", secret)
		}
	}
	if containsPrivateMaterial([]byte(`{"ok":"public"}`)) {
		t.Fatal("containsPrivateMaterial false positive on benign JSON")
	}

	h := hex.EncodeToString(make([]byte, sha256.Size))
	base := BundleManifest{
		SchemaVersion:     SchemaVersion,
		BundleID:          "kvev-0123456789abcdef01234567",
		CreatedAtUTC:      time.Now().UTC().Format(time.RFC3339Nano),
		CompletenessScope: ScopeCompleteJournal,
		Algorithm:         "ed25519",
		SignatureContext:  SignatureCtx,
		Issuer:            "ops-ev",
		KeyID:             "kvid-1",
		SignatureB64:      "AA==",
		Files: []BundleFileEntry{
			{BundlePath: "audit_excerpt.jsonl", Kind: "audit", SHA256: h, ByteCount: 10},
		},
	}
	for _, mut := range []func(*BundleManifest){
		func(m *BundleManifest) { m.Algorithm = "rsa" },
		func(m *BundleManifest) { m.SignatureContext = "wrong" },
		func(m *BundleManifest) { m.Issuer = "" },
		func(m *BundleManifest) { m.CreatedAtUTC = "bad-ts" },
		func(m *BundleManifest) { m.Files = nil },
		func(m *BundleManifest) {
			m.Files = []BundleFileEntry{{BundlePath: "../escape", SHA256: h, ByteCount: 1}}
		},
		func(m *BundleManifest) { m.Files = []BundleFileEntry{m.Files[0], m.Files[0]} },
		func(m *BundleManifest) {
			m.Files = []BundleFileEntry{{BundlePath: "big.bin", SHA256: h, ByteCount: MaxTotalBundleBytes + 1}}
		},
		func(m *BundleManifest) {
			for i := 0; i < 5; i++ {
				m.Files = append(m.Files, BundleFileEntry{BundlePath: "f" + strings.Repeat("a", i+1) + ".json", SHA256: h, ByteCount: MaxBundleFileBytes})
			}
		},
	} {
		clone := base
		clone.Files = append([]BundleFileEntry(nil), base.Files...)
		mut(&clone)
		raw, _ := json.Marshal(clone)
		if _, err := DecodeManifest(raw); err == nil {
			t.Errorf("DecodeManifest unexpectedly accepted invalid manifest: %+v", clone)
		}
	}
}
