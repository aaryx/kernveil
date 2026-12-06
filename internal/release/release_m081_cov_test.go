package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelease_M081_ChecksumsArchivesAndTargets(t *testing.T) {
	tmp := t.TempDir()

	// WriteChecksums + ParseChecksums + VerifyChecksums error branches: missing file, tampered file, extra missing entry.
	f1 := filepath.Join(tmp, "a.bin")
	_ = os.WriteFile(f1, []byte("hello"), 0o600)
	sums := filepath.Join(tmp, "SHA256SUMS")
	if err := WriteChecksums(tmp, sums, []string{"a.bin"}); err != nil {
		t.Fatal(err)
	}
	rawSums, err := os.ReadFile(sums)
	if err != nil {
		t.Fatal(err)
	}
	if entries, perr := ParseChecksums(rawSums); perr != nil || len(entries) != 1 || entries[0].Filename != "a.bin" {
		t.Fatalf("ParseChecksums failed: entries=%+v err=%v", entries, perr)
	}
	if _, err := ParseChecksums(nil); err == nil {
		t.Fatal("expected ParseChecksums error on empty input")
	}
	if _, err := ParseChecksums([]byte(strings.Repeat("a", 64) + "  ../escape.bin\n")); err == nil {
		t.Fatal("expected ParseChecksums traversal rejection")
	}
	if err := VerifyChecksums(tmp, sums, []string{"a.bin"}); err != nil {
		t.Fatalf("VerifyChecksums valid failed: %v", err)
	}
	// Missing expected file.
	if err := VerifyChecksums(tmp, sums, []string{"a.bin", "b.bin"}); err == nil {
		t.Fatal("expected error when expected checksum missing")
	}
	// Corrupt checksums file syntax.
	_ = os.WriteFile(sums, []byte("not-a-checksum\n"), 0o600)
	if err := VerifyChecksums(tmp, sums, []string{"a.bin"}); err == nil {
		t.Fatal("expected syntax error in SHA256SUMS")
	}
	// Missing checksums file.
	if err := VerifyChecksums(tmp, filepath.Join(tmp, "missing-sums"), []string{"a.bin"}); err == nil {
		t.Fatal("expected missing sums error")
	}

	// VerifyArchiveSafety non-existent / bad extension / corrupt tar.gz / corrupt zip.
	if err := VerifyArchiveSafety(filepath.Join(tmp, "none.tar.gz")); err == nil {
		t.Fatal("expected missing archive error")
	}
	badTar := filepath.Join(tmp, "bad.tar.gz")
	_ = os.WriteFile(badTar, []byte("not-gzip"), 0o600)
	if err := VerifyArchiveSafety(badTar); err == nil {
		t.Fatal("expected corrupt tar.gz error")
	}
	badZip := filepath.Join(tmp, "bad.zip")
	_ = os.WriteFile(badZip, []byte("not-zip"), 0o600)
	if err := VerifyArchiveSafety(badZip); err == nil {
		t.Fatal("expected corrupt zip error")
	}
	unknownExt := filepath.Join(tmp, "foo.rar")
	_ = os.WriteFile(unknownExt, []byte("x"), 0o600)
	if err := VerifyArchiveSafety(unknownExt); err == nil {
		t.Fatal("expected unsupported archive format error")
	}
}
