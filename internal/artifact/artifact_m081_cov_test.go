package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestArtifact_M081_StoreSizeMismatchReadErrorAndRank(t *testing.T) {
	if (Digest{Algorithm: "unknown"}).Rank() != 0 {
		t.Fatal("expected unknown digest rank 0")
	}
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("kernveil-artifact-data")
	sum := sha256.Sum256(data)
	d := Digest{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}

	// Read error in Put.
	if _, _, err := st.Put(errReader{}, Expected{Digests: []Digest{d}}); err == nil {
		t.Fatal("expected read error from Put")
	}
	// Size mismatch in Put.
	if _, _, err := st.Put(strings.NewReader(string(data)), Expected{Digests: []Digest{d}, Size: int64(len(data) + 5)}); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("expected ErrSizeMismatch, got %v", err)
	}
	_ = io.EOF
}
