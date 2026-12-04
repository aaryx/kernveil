package release

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSupportedTargetsContract(t *testing.T) {
	targets := SupportedTargets()
	if len(targets) != 5 {
		t.Fatalf("len(SupportedTargets) = %d, want 5", len(targets))
	}
	for _, tgt := range targets {
		name := tgt.ArchiveName("v0.7.0-rc.1")
		if tgt.GOOS == "windows" {
			if !strings.HasSuffix(name, ".zip") || tgt.ExecutableName() != "kernveil.exe" {
				t.Fatalf("unexpected windows target naming: %+v -> %s", tgt, name)
			}
		} else {
			if !strings.HasSuffix(name, ".tar.gz") || tgt.ExecutableName() != "kernveil" {
				t.Fatalf("unexpected unix target naming: %+v -> %s", tgt, name)
			}
		}
	}
}

func TestDeterministicArchivesIdenticalRegardlessOfEntryOrder(t *testing.T) {
	dir := t.TempDir()
	ts := time.Unix(1733320000, 0).UTC()

	entriesA := []ArchiveEntry{
		{Name: "kernveil_v0.7.0-rc.1_linux_amd64/README.md", Mode: 0o644, Data: []byte("readme\n")},
		{Name: "kernveil_v0.7.0-rc.1_linux_amd64/kernveil", Mode: 0o755, Data: []byte("ELF-PAYLOAD")},
	}
	entriesB := []ArchiveEntry{entriesA[1], entriesA[0]}

	tar1 := filepath.Join(dir, "a.tar.gz")
	tar2 := filepath.Join(dir, "b.tar.gz")
	if err := WriteDeterministicTarGz(tar1, entriesA, ts); err != nil {
		t.Fatal(err)
	}
	if err := WriteDeterministicTarGz(tar2, entriesB, ts); err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile(tar1)
	b2, _ := os.ReadFile(tar2)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("deterministic tar.gz outputs differ")
	}
	if err := VerifyArchiveSafety(tar1); err != nil {
		t.Fatalf("VerifyArchiveSafety(tar1): %v", err)
	}

	zip1 := filepath.Join(dir, "a.zip")
	zip2 := filepath.Join(dir, "b.zip")
	if err := WriteDeterministicZip(zip1, entriesA, ts); err != nil {
		t.Fatal(err)
	}
	if err := WriteDeterministicZip(zip2, entriesB, ts); err != nil {
		t.Fatal(err)
	}
	z1, _ := os.ReadFile(zip1)
	z2, _ := os.ReadFile(zip2)
	if !bytes.Equal(z1, z2) {
		t.Fatalf("deterministic zip outputs differ")
	}
	if err := VerifyArchiveSafety(zip1); err != nil {
		t.Fatalf("VerifyArchiveSafety(zip1): %v", err)
	}
}

func TestVerifyArchiveSafetyRejectsTraversalAndSymlink(t *testing.T) {
	dir := t.TempDir()

	// Unsafe tar with symlink entry
	tarPath := filepath.Join(dir, "symlink.tar.gz")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{
		Name:     "pkg/evil-link",
		Typeflag: tar.TypeSymlink,
		Linkname: "/etc/passwd",
		Mode:     0o777,
	})
	_ = tw.Close()
	_ = gw.Close()
	_ = os.WriteFile(tarPath, buf.Bytes(), 0o600)
	if err := VerifyArchiveSafety(tarPath); err == nil {
		t.Fatalf("expected symlink tar to be rejected")
	}

	// Unsafe zip with traversal, backslash, leading slash, and drive-letter entries
	for _, badName := range []string{"../../outside.txt", "/etc/passwd", `pkg\evil`, "C:outside.txt"} {
		zipPath := filepath.Join(dir, "zipslip.zip")
		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		w, _ := zw.Create(badName)
		_, _ = w.Write([]byte("pwn"))
		_ = zw.Close()
		_ = os.WriteFile(zipPath, zbuf.Bytes(), 0o600)
		if err := VerifyArchiveSafety(zipPath); err == nil {
			t.Fatalf("expected unsafe zip entry %q to be rejected", badName)
		}
	}
}

func TestChecksumsWriteParseAndNegativeVerification(t *testing.T) {
	dir := t.TempDir()
	f1 := "kernveil_v0.7.0-rc.1_linux_amd64.tar.gz"
	f2 := "kernveil_v0.7.0-rc.1_windows_amd64.zip"
	if err := os.WriteFile(filepath.Join(dir, f1), []byte("archive-one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, f2), []byte("archive-two"), 0o600); err != nil {
		t.Fatal(err)
	}

	sums := filepath.Join(dir, "SHA256SUMS")
	if err := WriteChecksums(dir, sums, []string{f2, f1}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(dir, sums, []string{f1, f2}); err != nil {
		t.Fatalf("VerifyChecksums valid: %v", err)
	}

	// Negative 1: missing expected file
	if err := VerifyChecksums(dir, sums, []string{f1, f2, "missing.tar.gz"}); err == nil {
		t.Fatalf("expected error for missing expected artifact")
	}

	// Negative 2: modified archive byte fails verification
	if err := os.WriteFile(filepath.Join(dir, f1), []byte("archive-tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(dir, sums, []string{f1, f2}); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}

	// Negative 3: malformed / traversal / duplicate manifests rejected
	badSum := sha256.Sum256([]byte("x"))
	badHex := hex.EncodeToString(badSum[:])
	badManifests := []string{
		"",
		badHex + " ../escape.tar.gz\n",
		badHex + "  sub/file.tar.gz\n",
		badHex + "  dup.tar.gz\n" + badHex + "  dup.tar.gz\n",
		strings.ToUpper(badHex) + "  upper.tar.gz\n",
	}
	for i, m := range badManifests {
		if _, err := ParseChecksums([]byte(m)); err == nil {
			t.Fatalf("case %d: expected ParseChecksums error for %q", i, m)
		}
	}
}

func FuzzParseChecksums(f *testing.F) {
	sum := sha256.Sum256([]byte("seed"))
	h := hex.EncodeToString(sum[:])
	f.Add([]byte(h + "  kernveil_v0.7.0-rc.1_linux_amd64.tar.gz\n"))
	f.Add([]byte(h + "  ../evil\n"))
	f.Add([]byte("short  file.tar.gz\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := ParseChecksums(data)
		if err == nil {
			if len(entries) == 0 {
				t.Fatalf("empty entries returned with nil error")
			}
			for _, e := range entries {
				if len(e.Digest) != 64 || strings.ContainsAny(e.Filename, `/\`) {
					t.Fatalf("unsafe entry leaked past parser: %+v", e)
				}
			}
		}
	})
}
