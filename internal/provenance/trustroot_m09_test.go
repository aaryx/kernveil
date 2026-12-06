package provenance_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/provenance"
)

func TestMission09_D09_04_TrustRootStoreConcurrencyAndDefensiveCopy(t *testing.T) {
	trustedRootJSON, _, _, _ := loadRealSigstoreFixtures(t)
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	store, err := provenance.OpenTrustRootStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitRootWithUpdater("sigstore-pg", "pg-v1", trustedRootJSON, now.Add(30*24*time.Hour), now, "init", hex.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}

	// Defensive copy: external mutation of returned Document().Records MUST NOT corrupt store state.
	doc := store.Document()
	if len(doc.Records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(doc.Records))
	}
	doc.Records[0].Status = "REVOKED"
	if store.Document().Records[0].Status != provenance.RootStatusActive {
		t.Fatalf("Document() leaked internal Records slice backing array!")
	}

	// Concurrent reads via Document() & ActiveTrustedMaterial() alongside signed root rotation under -race.
	var wg sync.WaitGroup
	sig, err := provenance.SignRootUpdate(priv, "sigstore-pg", "pg-v2", 2, trustedRootJSON, now.Add(60*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				d := store.Document()
				if len(d.Records) == 0 {
					t.Errorf("empty records seen during concurrent read")
				}
				_, _, _ = store.ActiveTrustedMaterial(now.Add(time.Minute), "")
				if idx == 0 && j == 5 {
					_, _ = store.UpdateRootSigned("pg-v2", 2, trustedRootJSON, "", now.Add(60*24*time.Hour), now.Add(time.Minute), "rotate", sig)
				}
			}
		}(i)
	}
	wg.Wait()
}
