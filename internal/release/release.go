// Package release implements deterministic cross-platform release packaging,
// archive safety validation, and fail-closed SHA256SUMS verification using only Go stdlib.
package release

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/buildinfo"
)

// Target identifies a supported release build architecture pair.
type Target struct {
	GOOS         string `json:"goos"`
	GOARCH       string `json:"goarch"`
	Confinement  string `json:"confinement"`
	SupportLevel string `json:"support_level"`
}

// SupportedTargets returns the canonical Mission 07 release build matrix.
func SupportedTargets() []Target {
	return []Target{
		{GOOS: "linux", GOARCH: "amd64", Confinement: "full-confined-landlock-seccomp-ns", SupportLevel: "primary"},
		{GOOS: "linux", GOARCH: "arm64", Confinement: "gateway-monitor-only-fail-closed-confined", SupportLevel: "portable-tier"},
		{GOOS: "darwin", GOARCH: "amd64", Confinement: "gateway-monitor-only-fail-closed-confined", SupportLevel: "portable-tier"},
		{GOOS: "darwin", GOARCH: "arm64", Confinement: "gateway-monitor-only-fail-closed-confined", SupportLevel: "portable-tier"},
		{GOOS: "windows", GOARCH: "amd64", Confinement: "gateway-monitor-only-fail-closed-confined", SupportLevel: "portable-tier"},
	}
}

// ExecutableName returns the binary filename inside the release archive.
func (t Target) ExecutableName() string {
	if t.GOOS == "windows" {
		return "kernveil.exe"
	}
	return "kernveil"
}

// ArchiveFormat returns the archive extension ("zip" for Windows, "tar.gz" for POSIX).
func (t Target) ArchiveFormat() string {
	if t.GOOS == "windows" {
		return "zip"
	}
	return "tar.gz"
}

// Stem returns the canonical directory and base filename stem for a versioned release target.
func (t Target) Stem(version string) string {
	return fmt.Sprintf("kernveil_%s_%s_%s", version, t.GOOS, t.GOARCH)
}

// ArchiveName returns the canonical release archive filename.
func (t Target) ArchiveName(version string) string {
	return t.Stem(version) + "." + t.ArchiveFormat()
}

// BuildConfig describes deterministic compiler and packager inputs for a release run.
type BuildConfig struct {
	RepoRoot        string
	OutDir          string
	GoBinary        string
	Version         string
	Commit          string
	Channel         string
	BuildStatus     string
	SourceDateEpoch int64
}

// BuiltArtifact records one compiled and packaged release target.
type BuiltArtifact struct {
	Target      Target `json:"target"`
	BinaryPath  string `json:"binary_path"`
	BinarySHA   string `json:"binary_sha256"`
	BinaryBytes int64  `json:"binary_bytes"`
	ArchivePath string `json:"archive_path"`
	ArchiveName string `json:"archive_name"`
	ArchiveSHA  string `json:"archive_sha256"`
	ArchiveSize int64  `json:"archive_bytes"`
}

// ArchiveEntry represents one regular file included inside a deterministic release archive.
type ArchiveEntry struct {
	Name string
	Mode int64
	Data []byte
}

// ChecksumEntry represents one verified `<sha256>  <filename>` line from SHA256SUMS.
type ChecksumEntry struct {
	Digest   string
	Filename string
}

// BuildAll compiles all SupportedTargets with deterministic linker flags, packages
// canonical archives, writes SHA256SUMS, and verifies SHA256SUMS fail-closed.
func BuildAll(ctx context.Context, cfg BuildConfig) ([]BuiltArtifact, string, error) {
	if _, err := buildinfo.ParseSemverTag(cfg.Version); err != nil {
		return nil, "", fmt.Errorf("invalid release version: %w", err)
	}
	if cfg.RepoRoot == "" {
		return nil, "", fmt.Errorf("repo root is required")
	}
	if cfg.OutDir == "" {
		return nil, "", fmt.Errorf("output directory is required")
	}
	goBin := cfg.GoBinary
	if goBin == "" {
		goBin = "go"
	}
	if cfg.Commit == "" {
		cfg.Commit = "unknown"
	}
	if cfg.Channel == "" {
		if strings.Contains(cfg.Version, "-rc.") {
			cfg.Channel = "rc"
		} else {
			cfg.Channel = "release"
		}
	}
	if cfg.BuildStatus == "" {
		if cfg.Channel == "rc" {
			cfg.BuildStatus = "pre-release"
		} else {
			cfg.BuildStatus = "release"
		}
	}
	modTime := time.Unix(cfg.SourceDateEpoch, 0).UTC()

	docFiles := []string{"README.md", "LICENSE", "SECURITY.md", "THIRD_PARTY_NOTICES.md"}
	docData := make(map[string][]byte, len(docFiles))
	for _, name := range docFiles {
		b, err := os.ReadFile(filepath.Join(cfg.RepoRoot, name)) // #nosec G304 -- explicit fixed documentation filenames under caller-selected RepoRoot
		if err != nil {
			return nil, "", fmt.Errorf("read required release file %s: %w", name, err)
		}
		docData[name] = b
	}

	if err := os.MkdirAll(cfg.OutDir, 0o750); err != nil {
		return nil, "", fmt.Errorf("create output directory: %w", err)
	}
	binStageDir := filepath.Join(cfg.OutDir, "bin")
	if err := os.MkdirAll(binStageDir, 0o750); err != nil {
		return nil, "", fmt.Errorf("create staged binary directory: %w", err)
	}

	epochStr := strconv.FormatInt(cfg.SourceDateEpoch, 10)
	ldflags := strings.Join([]string{
		"-s", "-w", "-buildid=",
		fmt.Sprintf("-X github.com/aaryx/kernveil/internal/buildinfo.Version=%s", cfg.Version),
		fmt.Sprintf("-X github.com/aaryx/kernveil/internal/buildinfo.Commit=%s", cfg.Commit),
		fmt.Sprintf("-X github.com/aaryx/kernveil/internal/buildinfo.Channel=%s", cfg.Channel),
		fmt.Sprintf("-X github.com/aaryx/kernveil/internal/buildinfo.BuildStatus=%s", cfg.BuildStatus),
		fmt.Sprintf("-X github.com/aaryx/kernveil/internal/buildinfo.SourceDateEpoch=%s", epochStr),
	}, " ")

	targets := SupportedTargets()
	results := make([]BuiltArtifact, 0, len(targets))
	archiveNames := make([]string, 0, len(targets))

	for _, tgt := range targets {
		binSubdir := filepath.Join(binStageDir, tgt.GOOS+"_"+tgt.GOARCH)
		if err := os.MkdirAll(binSubdir, 0o750); err != nil {
			return nil, "", fmt.Errorf("create target bin dir: %w", err)
		}
		binPath := filepath.Join(binSubdir, tgt.ExecutableName())

		cmd := exec.CommandContext(ctx, goBin, "build", "-trimpath", "-ldflags="+ldflags, "-o", binPath, "./cmd/kernveil") // #nosec G204 -- controlled build invocation with explicit Go binary and fixed package target
		cmd.Dir = cfg.RepoRoot
		cmd.Env = filteredGoBuildEnv(os.Environ(), tgt.GOOS, tgt.GOARCH, epochStr)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, "", fmt.Errorf("compile %s/%s failed: %w\n%s", tgt.GOOS, tgt.GOARCH, err, string(out))
		}

		binBytes, err := os.ReadFile(binPath) // #nosec G304 -- newly compiled target path
		if err != nil {
			return nil, "", fmt.Errorf("read built binary %s: %w", binPath, err)
		}
		binSHA := sha256Hex(binBytes)

		stem := tgt.Stem(cfg.Version)
		entries := make([]ArchiveEntry, 0, 1+len(docFiles))
		entries = append(entries, ArchiveEntry{
			Name: path.Join(stem, tgt.ExecutableName()),
			Mode: 0o755,
			Data: binBytes,
		})
		for _, doc := range docFiles {
			entries = append(entries, ArchiveEntry{
				Name: path.Join(stem, doc),
				Mode: 0o644,
				Data: docData[doc],
			})
		}

		archName := tgt.ArchiveName(cfg.Version)
		archPath := filepath.Join(cfg.OutDir, archName)
		if tgt.ArchiveFormat() == "zip" {
			err = WriteDeterministicZip(archPath, entries, modTime)
		} else {
			err = WriteDeterministicTarGz(archPath, entries, modTime)
		}
		if err != nil {
			return nil, "", fmt.Errorf("package %s: %w", archName, err)
		}
		if err := VerifyArchiveSafety(archPath); err != nil {
			return nil, "", fmt.Errorf("archive safety check %s: %w", archName, err)
		}

		archBytes, err := os.ReadFile(archPath) // #nosec G304 -- newly written archive path
		if err != nil {
			return nil, "", fmt.Errorf("read archive %s: %w", archPath, err)
		}

		results = append(results, BuiltArtifact{
			Target:      tgt,
			BinaryPath:  binPath,
			BinarySHA:   binSHA,
			BinaryBytes: int64(len(binBytes)),
			ArchivePath: archPath,
			ArchiveName: archName,
			ArchiveSHA:  sha256Hex(archBytes),
			ArchiveSize: int64(len(archBytes)),
		})
		archiveNames = append(archiveNames, archName)
	}

	sumsPath := filepath.Join(cfg.OutDir, "SHA256SUMS")
	if err := WriteChecksums(cfg.OutDir, sumsPath, archiveNames); err != nil {
		return nil, "", err
	}
	if err := VerifyChecksums(cfg.OutDir, sumsPath, archiveNames); err != nil {
		return nil, "", err
	}
	return results, sumsPath, nil
}

// WriteDeterministicTarGz writes a reproducible gzipped tar archive with sorted entries,
// canonical POSIX paths, zeroed UID/GID, and fixed UTC ModTime.
func WriteDeterministicTarGz(outPath string, entries []ArchiveEntry, modTime time.Time) error {
	sorted, err := validateAndSortEntries(entries)
	if err != nil {
		return err
	}
	utc := modTime.UTC()

	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	gw.Header.ModTime = utc
	gw.Header.OS = 255 // unknown/neutral OS byte for cross-host reproducibility

	tw := tar.NewWriter(gw)
	for _, e := range sorted {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.Name,
			Size:     int64(len(e.Data)),
			Mode:     e.Mode,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			ModTime:  utc,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(e.Data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gw.Close(); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o600)
}

// WriteDeterministicZip writes a reproducible ZIP archive with sorted entries,
// fixed UTC timestamps, and explicit Unix file permissions.
func WriteDeterministicZip(outPath string, entries []ArchiveEntry, modTime time.Time) error {
	sorted, err := validateAndSortEntries(entries)
	if err != nil {
		return err
	}
	utc := modTime.UTC()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range sorted {
		fh := &zip.FileHeader{
			Name:     e.Name,
			Method:   zip.Deflate,
			Modified: utc,
		}
		if e.Mode < 0 || e.Mode > 0o777 {
			return fmt.Errorf("archive entry %q mode %#o out of bounds", e.Name, e.Mode)
		}
		fh.SetMode(fs.FileMode(uint32(e.Mode))) // #nosec G115 -- bounds checked above [0..0777]
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		if _, err := w.Write(e.Data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o600)
}

// VerifyArchiveSafety inspects an archive and rejects unsafe entry names, path traversal,
// duplicate entries, or symlink/special file entries.
func VerifyArchiveSafety(archivePath string) error {
	seen := make(map[string]struct{})
	checkEntry := func(name string, isRegular bool) error {
		if err := validateArchiveMemberPath(name); err != nil {
			return err
		}
		if !isRegular {
			return fmt.Errorf("archive member %q is not a regular file", name)
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("duplicate archive member %q", name)
		}
		seen[name] = struct{}{}
		return nil
	}

	if strings.HasSuffix(archivePath, ".zip") {
		r, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("open zip %s: %w", archivePath, err)
		}
		defer r.Close()
		for _, f := range r.File {
			mode := f.Mode()
			isRegular := !f.FileInfo().IsDir() && (mode&os.ModeSymlink == 0)
			if err := checkEntry(f.Name, isRegular); err != nil {
				return err
			}
		}
		return nil
	}

	f, err := os.Open(archivePath) // #nosec G304 -- caller-validated archive path
	if err != nil {
		return err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := checkEntry(hdr.Name, hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA); err != nil {
			return err
		}
	}
}

// WriteChecksums hashes each safe relative filename in dir and writes GNU SHA256SUMS format.
func WriteChecksums(dir, sumsPath string, filenames []string) error {
	names := append([]string(nil), filenames...)
	sort.Strings(names)
	seen := make(map[string]struct{}, len(names))

	var b strings.Builder
	for _, name := range names {
		if err := validateFlatFilename(name); err != nil {
			return err
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("duplicate filename in checksum list: %q", name)
		}
		seen[name] = struct{}{}
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- flat filename validated to contain zero path separators or traversal
		if err != nil {
			return fmt.Errorf("hash %s: %w", name, err)
		}
		fmt.Fprintf(&b, "%s  %s\n", sha256Hex(data), name)
	}
	return os.WriteFile(sumsPath, []byte(b.String()), 0o600)
}

// ParseChecksums strictly parses a GNU SHA256SUMS manifest and rejects traversal,
// duplicate filenames, or malformed digests.
func ParseChecksums(data []byte) ([]ChecksumEntry, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return nil, fmt.Errorf("checksum manifest size out of bounds (%d bytes)", len(data))
	}
	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	entries := make([]ChecksumEntry, 0, len(rawLines))
	seen := make(map[string]struct{})

	for idx, line := range rawLines {
		if line == "" {
			continue
		}
		// GNU sha256sum requires two spaces ("  ") or binary marker (" *").
		sepIdx := -1
		if len(line) > 66 && line[64] == ' ' && (line[65] == ' ' || line[65] == '*') {
			sepIdx = 64
		}
		if sepIdx != 64 {
			return nil, fmt.Errorf("line %d: malformed checksum entry", idx+1)
		}
		digest := line[:64]
		if !isLowerHex64(digest) {
			return nil, fmt.Errorf("line %d: invalid lowercase sha256 hex digest", idx+1)
		}
		name := line[66:]
		if err := validateFlatFilename(name); err != nil {
			return nil, fmt.Errorf("line %d: %w", idx+1, err)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("line %d: duplicate filename %q", idx+1, name)
		}
		seen[name] = struct{}{}
		entries = append(entries, ChecksumEntry{Digest: digest, Filename: name})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("checksum manifest contains zero entries")
	}
	return entries, nil
}

// VerifyChecksums parses sumsPath and verifies every expected filename against dir fail-closed.
func VerifyChecksums(dir, sumsPath string, expectedFiles []string) error {
	manifestData, err := os.ReadFile(sumsPath) // #nosec G304 -- caller-selected checksum manifest path
	if err != nil {
		return fmt.Errorf("read checksums %s: %w", sumsPath, err)
	}
	entries, err := ParseChecksums(manifestData)
	if err != nil {
		return err
	}

	byName := make(map[string]string, len(entries))
	for _, e := range entries {
		byName[e.Filename] = e.Digest
		fileData, err := os.ReadFile(filepath.Join(dir, e.Filename)) // #nosec G304 -- flat filename validated by ParseChecksums
		if err != nil {
			return fmt.Errorf("missing file referenced in checksums %q: %w", e.Filename, err)
		}
		actual := sha256Hex(fileData)
		if actual != e.Digest {
			return fmt.Errorf("sha256 mismatch for %s: got %s want %s", e.Filename, actual, e.Digest)
		}
	}

	for _, exp := range expectedFiles {
		if _, ok := byName[exp]; !ok {
			return fmt.Errorf("expected artifact %q missing from checksum manifest", exp)
		}
	}
	return nil
}

func validateAndSortEntries(entries []ArchiveEntry) ([]ArchiveEntry, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("archive must contain at least one entry")
	}
	seen := make(map[string]struct{}, len(entries))
	sorted := append([]ArchiveEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})
	for _, e := range sorted {
		if err := validateArchiveMemberPath(e.Name); err != nil {
			return nil, err
		}
		if _, dup := seen[e.Name]; dup {
			return nil, fmt.Errorf("duplicate archive entry %q", e.Name)
		}
		seen[e.Name] = struct{}{}
	}
	return sorted, nil
}

func validateArchiveMemberPath(name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.ContainsRune(name, ':') || strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("unsafe archive member path %q", name)
	}
	parts := strings.Split(name, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("invalid path segment %q in archive member %q", p, name)
		}
	}
	return nil
}

func validateFlatFilename(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`+"\x00\r\n\t") {
		return fmt.Errorf("unsafe flat filename %q", name)
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return false
	}
	return strings.ToLower(s) == s
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func filteredGoBuildEnv(environ []string, goos, goarch, epoch string) []string {
	env := make([]string, 0, len(environ)+6)
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(k) {
		case "GOOS", "GOARCH", "CGO_ENABLED", "SOURCE_DATE_EPOCH", "GOCACHE", "GOMODCACHE", "GOPATH", "PATH", "HOME", "USERPROFILE", "LOCALAPPDATA", "TMP", "TEMP", "SYSTEMROOT":
			if k == "GOOS" || k == "GOARCH" || k == "CGO_ENABLED" || k == "SOURCE_DATE_EPOCH" {
				continue
			}
			env = append(env, kv)
		}
	}
	env = append(env,
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
		"SOURCE_DATE_EPOCH="+epoch,
	)
	return env
}
