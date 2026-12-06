package snapshot

import (
	"strings"
	"testing"
)

func TestSnapshot_M081_NilStoreAndIDHelpers(t *testing.T) {
	var nilStore *Store
	if nilStore.Dir() != "" {
		t.Fatal("expected empty Dir() on nil store")
	}
	if ValidSnapshotID("kvsnap-short") || ValidSnapshotID("bad-0123456789abcdef") || ValidSnapshotID("kvsnap-ZZZZZZZZZZZZ") || !ValidSnapshotID("kvsnap-0123456789abcdef") {
		t.Fatal("ValidSnapshotID boundary mismatch")
	}
	if isHexSHA256("abc") || isHexSHA256(strings.Repeat("G", 64)) || !isHexSHA256(strings.Repeat("a", 64)) {
		t.Fatal("isHexSHA256 mismatch")
	}
}
