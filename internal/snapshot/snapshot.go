// Package snapshot implements bounded, traversal-resistant os.Root filesystem
// snapshotting with content-addressed SHA-256 blob storage and deterministic diffing.
//
// Security boundaries:
//   - Snapshots operate strictly via Go's os.OpenRoot containment; symlinks and special
//     files (FIFO, socket, device, reparse points) are never followed or copied.
//   - Snapshots capture local filesystem regular files/dirs within explicit resource
//     quotas only; they never capture remote state, kernel memory, or arbitrary OS roots.
package snapshot

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/safefs"
)

const (
	SchemaVersion = 1

	DefaultMaxFiles      = 10000
	DefaultMaxFileBytes  = 32 << 20  // 32 MiB
	DefaultMaxTotalBytes = 256 << 20 // 256 MiB
	DefaultMaxDepth      = 32
	MaxManifestBytes     = 16 << 20

	EntryRegular     = "REGULAR_FILE"
	EntryDir         = "DIR"
	EntryUnsupported = "UNSUPPORTED"

	DiffCreated     = "CREATED"
	DiffModified    = "MODIFIED"
	DiffDeleted     = "DELETED"
	DiffModeChanged = "MODE_CHANGED"
	DiffUnchanged   = "UNCHANGED"
	DiffUnsupported = "UNSUPPORTED"
	DiffUncertain   = "UNCERTAIN"
)

var (
	ErrInvalidRoot            = errors.New("snapshot: target root is unsafe or outside enrolled boundaries")
	ErrLimitExceeded          = errors.New("snapshot: capture resource quota exceeded")
	ErrConcurrentModification = errors.New("snapshot: workspace mutated concurrently during capture")
	ErrNotFound               = errors.New("snapshot: snapshot not found")
	ErrBlobCorrupt            = errors.New("snapshot: stored content-addressed blob corrupt or missing")
)

// Limits bounds snapshot traversal to prevent resource exhaustion and unbounded disk copy.
type Limits struct {
	MaxFiles        int
	MaxFileBytes    int64
	MaxTotalBytes   int64
	MaxDepth        int
	ExcludePrefixes []string
}

var reservedKERNVEILStoreNames = []string{
	".kernveil-identity",
	".kernveil-approvals",
	".kernveil-audit",
	".kernveil-snapshots",
	".kernveil-recovery",
	".kernveil-sessions",
	".kernveil-trustroots",
}

func (l Limits) normalized() Limits {
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultMaxFiles
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = DefaultMaxFileBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultMaxDepth
	}
	seen := make(map[string]struct{}, len(l.ExcludePrefixes)+len(reservedKERNVEILStoreNames))
	outExcl := make([]string, 0, len(l.ExcludePrefixes)+len(reservedKERNVEILStoreNames))
	for _, p := range l.ExcludePrefixes {
		clean := strings.Trim(filepath.ToSlash(strings.TrimSpace(p)), "/")
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; !dup {
			seen[clean] = struct{}{}
			outExcl = append(outExcl, clean)
		}
	}
	for _, r := range reservedKERNVEILStoreNames {
		if _, dup := seen[r]; !dup {
			seen[r] = struct{}{}
			outExcl = append(outExcl, r)
		}
	}
	l.ExcludePrefixes = outExcl
	return l
}

// Entry records one observed filesystem node under the enrolled root.
type Entry struct {
	RelPath     string `json:"rel_path"`
	Type        string `json:"type"`
	Size        int64  `json:"size"`
	Mode        uint32 `json:"mode"`
	ModTimeUTC  string `json:"mod_time_utc,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	HardLinks   uint64 `json:"hard_links,omitempty"`
	Recoverable bool   `json:"recoverable"`
	Note        string `json:"note,omitempty"`
}

// Manifest is persisted at <store>/manifests/<snapshot_id>.json.
type Manifest struct {
	SchemaVersion  int     `json:"schema_version"`
	SnapshotID     string  `json:"snapshot_id"`
	SessionID      string  `json:"session_id,omitempty"`
	Label          string  `json:"label,omitempty"`
	TargetRoot     string  `json:"target_root"`
	CreatedAtUTC   string  `json:"created_at_utc"`
	FileCount      int     `json:"file_count"`
	TotalBytes     int64   `json:"total_bytes"`
	UnsupportedCnt int     `json:"unsupported_count"`
	ManifestDigest string  `json:"manifest_digest"`
	StateDigest    string  `json:"state_digest"`
	VerifiedClean  bool    `json:"verified_clean"`
	Entries        []Entry `json:"entries"`
}

// CreateInput parameterizes capturing a new content-addressed snapshot.
type CreateInput struct {
	TargetRoot     string
	SessionID      string
	Label          string
	ProtectedDirs  []string
	Limits         Limits
	RejectSpecials bool
	Now            time.Time
}

// DiffEntry describes a deterministic state difference between two snapshots or snapshot vs live root.
type DiffEntry struct {
	RelPath      string `json:"rel_path"`
	Change       string `json:"change"`
	BeforeType   string `json:"before_type,omitempty"`
	AfterType    string `json:"after_type,omitempty"`
	BeforeSHA256 string `json:"before_sha256,omitempty"`
	AfterSHA256  string `json:"after_sha256,omitempty"`
	BeforeMode   uint32 `json:"before_mode,omitempty"`
	AfterMode    uint32 `json:"after_mode,omitempty"`
	Recoverable  bool   `json:"recoverable"`
	Note         string `json:"note,omitempty"`
}

// DiffReport summarizes workspace delta and explicit non-causal boundary semantics.
type DiffReport struct {
	BeforeSnapshotID string      `json:"before_snapshot_id"`
	AfterSnapshotID  string      `json:"after_snapshot_id,omitempty"`
	TargetRoot       string      `json:"target_root"`
	ChangedCount     int         `json:"changed_count"`
	Entries          []DiffEntry `json:"entries"`
	CausalityNote    string      `json:"causality_note"`
}

// Store manages isolated content-addressed blobs and snapshot manifests.
type Store struct {
	mu  sync.Mutex
	dir string
}

// Open opens or initializes a snapshot store isolated at dir.
func Open(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("snapshot: store directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: abs}
	if err := s.ensureDirs(); err != nil {
		return nil, err
	}
	return s, nil
}

// Dir returns the absolute store directory path.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *Store) manifestsDir() string { return filepath.Join(s.dir, "manifests") }
func (s *Store) blobsDir() string     { return filepath.Join(s.dir, "blobs") }
func (s *Store) lockPath() string     { return filepath.Join(s.dir, ".snapshot.lock") }

func (s *Store) ensureDirs() error {
	for _, d := range []string{s.dir, s.manifestsDir(), s.blobsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("snapshot: create store dir: %w", err)
		}
	}
	return nil
}

func (s *Store) acquireLock() (func(), error) {
	s.mu.Lock()
	fl, err := safefs.LockFile(s.lockPath(), 10*time.Second)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	return func() {
		_ = fl.Close()
		s.mu.Unlock()
	}, nil
}

func newSnapshotID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kvsnap-" + hex.EncodeToString(b[:]), nil
}

// ValidSnapshotID checks snapshot identifier syntax to block path traversal.
func ValidSnapshotID(id string) bool {
	if !strings.HasPrefix(id, "kvsnap-") || len(id) < 15 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kvsnap-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// ValidateSnapshotRoot refuses dangerous roots (/, drive root, user home, store itself,
// protected KERNVEIL control/audit/auth directories, or symlinked root targets).
func ValidateSnapshotRoot(targetRoot, storeDir string, protectedDirs []string) (string, error) {
	trimmed := strings.TrimSpace(targetRoot)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty target root", ErrInvalidRoot)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRoot, err)
	}
	abs = filepath.Clean(abs)

	// Block filesystem roots (/ or Windows C:\) and HomeDir.
	if abs == "/" || abs == string(filepath.Separator) || (len(abs) <= 3 && filepath.VolumeName(abs) != "") {
		return "", fmt.Errorf("%w: filesystem root %q is forbidden", ErrInvalidRoot, abs)
	}
	if home, herr := os.UserHomeDir(); herr == nil && strings.TrimSpace(home) != "" {
		if sameNormPath(abs, filepath.Clean(home)) {
			return "", fmt.Errorf("%w: host home directory %q is forbidden", ErrInvalidRoot, abs)
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(abs), "/") {
		for _, r := range reservedKERNVEILStoreNames {
			if strings.EqualFold(seg, r) {
				return "", fmt.Errorf("%w: KERNVEIL control store directory %q cannot be enrolled as a snapshot root", ErrInvalidRoot, abs)
			}
		}
	}

	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("%w: stat %s: %v", ErrInvalidRoot, abs, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("%w: %s must be a real non-symlink directory", ErrInvalidRoot, abs)
	}

	if storeDir != "" {
		if absStore, serr := filepath.Abs(storeDir); serr == nil && pathsOverlap(abs, absStore) {
			return "", fmt.Errorf("%w: target root %q overlaps snapshot store %q", ErrInvalidRoot, abs, absStore)
		}
	}
	for _, pd := range protectedDirs {
		if strings.TrimSpace(pd) == "" {
			continue
		}
		if absPD, perr := filepath.Abs(pd); perr == nil && pathsOverlap(abs, absPD) {
			return "", fmt.Errorf("%w: target root %q overlaps protected KERNVEIL path %q", ErrInvalidRoot, abs, absPD)
		}
	}
	return abs, nil
}

// Create captures a bounded os.Root snapshot of TargetRoot into the isolated content-addressed store.
func (s *Store) Create(in CreateInput) (Manifest, error) {
	if s == nil {
		return Manifest{}, errors.New("snapshot: nil store")
	}
	if err := s.ensureDirs(); err != nil {
		return Manifest{}, err
	}
	absRoot, err := ValidateSnapshotRoot(in.TargetRoot, s.dir, in.ProtectedDirs)
	if err != nil {
		return Manifest{}, err
	}
	lim := in.Limits.normalized()
	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return Manifest{}, fmt.Errorf("snapshot: open root %s: %w", absRoot, err)
	}
	defer func() { _ = root.Close() }()

	unlock, err := s.acquireLock()
	if err != nil {
		return Manifest{}, err
	}
	defer unlock()

	snapID, err := newSnapshotID()
	if err != nil {
		return Manifest{}, err
	}

	var entries []Entry
	var fileCount int
	var totalBytes int64
	var unsupportedCnt int

	err = walkOSRoot(root, ".", 0, lim, in.RejectSpecials, &entries, &fileCount, &totalBytes, &unsupportedCnt, func(rel string, info fs.FileInfo) (string, error) {
		return s.ingestFromRoot(root, rel, info)
	})
	if err != nil {
		return Manifest{}, err
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].RelPath < entries[j].RelPath })

	manDigest, err := computeEntriesDigest("kernveil-snapshot-manifest-v1\x00", entries)
	if err != nil {
		return Manifest{}, err
	}
	stateDigest, err := ComputeLiveStateDigest(absRoot, lim)
	if err != nil {
		return Manifest{}, err
	}

	m := Manifest{
		SchemaVersion:  SchemaVersion,
		SnapshotID:     snapID,
		SessionID:      strings.TrimSpace(in.SessionID),
		Label:          strings.TrimSpace(in.Label),
		TargetRoot:     absRoot,
		CreatedAtUTC:   nowUTC.Format(time.RFC3339Nano),
		FileCount:      fileCount,
		TotalBytes:     totalBytes,
		UnsupportedCnt: unsupportedCnt,
		ManifestDigest: manDigest,
		StateDigest:    stateDigest,
		VerifiedClean:  unsupportedCnt == 0,
		Entries:        entries,
	}

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	mPath := filepath.Join(s.manifestsDir(), snapID+".json")
	if err := safefs.WriteAtomicReplace(mPath, append(raw, '\n'), 0o600, ".snap-tmp-*"); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func (s *Store) ingestFromRoot(root *os.Root, rel string, beforeInfo fs.FileInfo) (string, error) {
	f, err := root.Open(rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, beforeInfo.Size()+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) != beforeInfo.Size() {
		return "", fmt.Errorf("%w: size changed while reading %s", ErrConcurrentModification, rel)
	}
	afterInfo, err := root.Lstat(rel)
	if err != nil {
		return "", fmt.Errorf("%w: re-stat %s failed: %v", ErrConcurrentModification, rel, err)
	}
	if afterInfo.Size() != beforeInfo.Size() || !afterInfo.ModTime().Equal(beforeInfo.ModTime()) || afterInfo.Mode() != beforeInfo.Mode() {
		return "", fmt.Errorf("%w: metadata changed concurrently on %s", ErrConcurrentModification, rel)
	}

	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])

	blobDir := filepath.Join(s.blobsDir(), hexSum[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		return "", err
	}
	blobPath := filepath.Join(blobDir, hexSum)
	if existing, err := os.ReadFile(blobPath); err == nil {
		esum := sha256.Sum256(existing)
		if hex.EncodeToString(esum[:]) != hexSum {
			return "", fmt.Errorf("%w: pre-existing blob %s hash mismatch", ErrBlobCorrupt, hexSum)
		}
		return hexSum, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if err := safefs.WriteAtomicReplace(blobPath, data, 0o600, ".blob-tmp-*"); err != nil {
		return "", err
	}
	return hexSum, nil
}

// ComputeLiveStateDigest reads TargetRoot cleanly via os.Root and returns its deterministic
// canonical entries digest for pre/post recovery state verification.
func ComputeLiveStateDigest(targetRoot string, lim Limits) (string, error) {
	entries, _, err := ScanLiveRoot(targetRoot, lim)
	if err != nil {
		return "", err
	}
	return computeEntriesDigest("kernveil-live-state-v1\x00", entries)
}

// ScanLiveRoot inventories TargetRoot via os.Root without writing blobs to the store.
func ScanLiveRoot(targetRoot string, lim Limits) ([]Entry, int, error) {
	absRoot, err := filepath.Abs(targetRoot)
	if err != nil {
		return nil, 0, err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = root.Close() }()

	lim = lim.normalized()
	var entries []Entry
	var fileCount int
	var totalBytes int64
	var unsupportedCnt int

	err = walkOSRoot(root, ".", 0, lim, false, &entries, &fileCount, &totalBytes, &unsupportedCnt, func(rel string, info fs.FileInfo) (string, error) {
		f, err := root.Open(rel)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, lim.MaxFileBytes+1))
		if err != nil {
			return "", err
		}
		if n > lim.MaxFileBytes {
			return "", fmt.Errorf("%w: %s exceeds MaxFileBytes (%d)", ErrLimitExceeded, rel, lim.MaxFileBytes)
		}
		if n != info.Size() {
			return "", fmt.Errorf("%w: %s size changed during scan", ErrConcurrentModification, rel)
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].RelPath < entries[j].RelPath })
	return entries, unsupportedCnt, nil
}

func walkOSRoot(
	root *os.Root,
	relDir string,
	depth int,
	lim Limits,
	rejectSpecials bool,
	entries *[]Entry,
	fileCount *int,
	totalBytes *int64,
	unsupportedCnt *int,
	hashRegular func(rel string, info fs.FileInfo) (string, error),
) error {
	if depth > lim.MaxDepth {
		return fmt.Errorf("%w: directory depth %d exceeds limit %d", ErrLimitExceeded, depth, lim.MaxDepth)
	}
	dirFile, err := root.Open(relDir)
	if err != nil {
		return err
	}
	names, rerr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if rerr != nil {
		return rerr
	}
	sort.Strings(names)

	for _, name := range names {
		rel := name
		if relDir != "." {
			rel = path.Join(relDir, name)
		}
		if isExcluded(rel, lim.ExcludePrefixes) {
			continue
		}
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		mode := info.Mode()

		// Explicitly classify symlinks, FIFOs, sockets, devices, or irregular reparse points.
		if isUnsupportedMode(mode) {
			*unsupportedCnt++
			if rejectSpecials {
				return fmt.Errorf("%w: unsupported non-regular node %s (mode=%s)", ErrInvalidRoot, rel, mode.String())
			}
			*entries = append(*entries, Entry{
				RelPath:     rel,
				Type:        EntryUnsupported,
				Mode:        uint32(mode),
				ModTimeUTC:  info.ModTime().UTC().Format(time.RFC3339Nano),
				Recoverable: false,
				Note:        "non-regular or symlink node (" + mode.Type().String() + ")",
			})
			continue
		}

		if info.IsDir() {
			*entries = append(*entries, Entry{
				RelPath:     rel,
				Type:        EntryDir,
				Mode:        uint32(mode.Perm()),
				ModTimeUTC:  info.ModTime().UTC().Format(time.RFC3339Nano),
				Recoverable: true,
			})
			if err := walkOSRoot(root, rel, depth+1, lim, rejectSpecials, entries, fileCount, totalBytes, unsupportedCnt, hashRegular); err != nil {
				return err
			}
			continue
		}

		if !mode.IsRegular() {
			*unsupportedCnt++
			if rejectSpecials {
				return fmt.Errorf("%w: non-regular file %s", ErrInvalidRoot, rel)
			}
			*entries = append(*entries, Entry{
				RelPath:     rel,
				Type:        EntryUnsupported,
				Mode:        uint32(mode),
				Recoverable: false,
				Note:        "non-regular mode",
			})
			continue
		}

		*fileCount++
		if *fileCount > lim.MaxFiles {
			return fmt.Errorf("%w: file count %d exceeds MaxFiles (%d)", ErrLimitExceeded, *fileCount, lim.MaxFiles)
		}
		if info.Size() > lim.MaxFileBytes {
			return fmt.Errorf("%w: %s (%d bytes) exceeds MaxFileBytes (%d)", ErrLimitExceeded, rel, info.Size(), lim.MaxFileBytes)
		}
		*totalBytes += info.Size()
		if *totalBytes > lim.MaxTotalBytes {
			return fmt.Errorf("%w: total bytes %d exceeds MaxTotalBytes (%d)", ErrLimitExceeded, *totalBytes, lim.MaxTotalBytes)
		}

		digest, err := hashRegular(rel, info)
		if err != nil {
			return err
		}
		nlink := hardLinkCount(info)
		note := ""
		if nlink > 1 {
			note = fmt.Sprintf("hardlink_count=%d (atomic rename breaks link on Unix recovery)", nlink)
		}
		*entries = append(*entries, Entry{
			RelPath:     rel,
			Type:        EntryRegular,
			Size:        info.Size(),
			Mode:        uint32(mode.Perm()),
			ModTimeUTC:  info.ModTime().UTC().Format(time.RFC3339Nano),
			SHA256:      digest,
			HardLinks:   nlink,
			Recoverable: true,
			Note:        note,
		})
	}
	return nil
}

func isUnsupportedMode(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice|fs.ModeIrregular) != 0
}

func isExcluded(rel string, prefixes []string) bool {
	for _, p := range prefixes {
		p = strings.Trim(path.Clean(filepath.ToSlash(p)), "/")
		if p == "" || p == "." {
			continue
		}
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}

func computeEntriesDigest(prefix string, entries []Entry) (string, error) {
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		items = append(items, map[string]any{
			"rel_path":    e.RelPath,
			"type":        e.Type,
			"size":        e.Size,
			"mode":        e.Mode,
			"sha256":      e.SHA256,
			"recoverable": e.Recoverable,
		})
	}
	canon, err := identity.MarshalCanonical(items)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Get loads and validates a stored snapshot manifest without verifying every blob body.
func (s *Store) Get(snapshotID string) (Manifest, error) {
	if s == nil {
		return Manifest{}, errors.New("snapshot: nil store")
	}
	if !ValidSnapshotID(snapshotID) {
		return Manifest{}, fmt.Errorf("%w: invalid id %q", ErrNotFound, snapshotID)
	}
	raw, err := safefs.ReadBoundedFile(filepath.Join(s.manifestsDir(), snapshotID+".json"), MaxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Manifest{}, ErrNotFound
		}
		return Manifest{}, err
	}
	var m Manifest
	if err := safefs.DecodeStrictJSON(raw, MaxManifestBytes, &m); err != nil {
		return Manifest{}, err
	}
	if m.SchemaVersion != SchemaVersion || m.SnapshotID != snapshotID {
		return Manifest{}, errors.New("snapshot: manifest header mismatch")
	}
	wantDigest, err := computeEntriesDigest("kernveil-snapshot-manifest-v1\x00", m.Entries)
	if err != nil || wantDigest != m.ManifestDigest {
		return Manifest{}, errors.New("snapshot: manifest_digest tamper detected")
	}
	return m, nil
}

// List returns stored manifests sorted newest-first.
func (s *Store) List() ([]Manifest, error) {
	if s == nil {
		return nil, errors.New("snapshot: nil store")
	}
	entries, err := os.ReadDir(s.manifestsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Manifest
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		m, err := s.Get(id)
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtUTC > out[j].CreatedAtUTC })
	return out, nil
}

// ReadBlobVerified reads the blob for expectedSHA256 and verifies SHA-256 integrity before returning.
func (s *Store) ReadBlobVerified(expectedSHA256 string) ([]byte, error) {
	if !isHexSHA256(expectedSHA256) {
		return nil, fmt.Errorf("%w: invalid sha256 %q", ErrBlobCorrupt, expectedSHA256)
	}
	blobPath := filepath.Join(s.blobsDir(), expectedSHA256[:2], expectedSHA256)
	data, err := safefs.ReadBoundedFile(blobPath, DefaultMaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlobCorrupt, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != expectedSHA256 {
		return nil, fmt.Errorf("%w: stored blob digest mismatch for %s", ErrBlobCorrupt, expectedSHA256)
	}
	return data, nil
}

// VerifySnapshot verifies the manifest digest and every content-addressed regular file blob.
func (s *Store) VerifySnapshot(snapshotID string) (Manifest, error) {
	m, err := s.Get(snapshotID)
	if err != nil {
		return Manifest{}, err
	}
	for _, e := range m.Entries {
		if e.Type != EntryRegular {
			continue
		}
		data, err := s.ReadBlobVerified(e.SHA256)
		if err != nil {
			return m, fmt.Errorf("snapshot %s file %s: %w", snapshotID, e.RelPath, err)
		}
		if int64(len(data)) != e.Size {
			return m, fmt.Errorf("%w: size mismatch on %s (%d != %d)", ErrBlobCorrupt, e.RelPath, len(data), e.Size)
		}
	}
	return m, nil
}

// Diff compares two stored snapshots cleanly.
func (s *Store) Diff(beforeID, afterID string, includeUnchanged bool) (DiffReport, error) {
	before, err := s.Get(beforeID)
	if err != nil {
		return DiffReport{}, err
	}
	after, err := s.Get(afterID)
	if err != nil {
		return DiffReport{}, err
	}
	return DiffEntries(before.SnapshotID, after.SnapshotID, before.TargetRoot, before.Entries, after.Entries, includeUnchanged), nil
}

// DiffLive compares a stored snapshot against the current live filesystem state under TargetRoot.
func (s *Store) DiffLive(beforeID, targetRoot string, lim Limits, includeUnchanged bool) (DiffReport, error) {
	before, err := s.Get(beforeID)
	if err != nil {
		return DiffReport{}, err
	}
	if strings.TrimSpace(targetRoot) == "" {
		targetRoot = before.TargetRoot
	}
	liveEntries, _, err := ScanLiveRoot(targetRoot, lim)
	if err != nil {
		return DiffReport{}, err
	}
	return DiffEntries(before.SnapshotID, "LIVE", targetRoot, before.Entries, liveEntries, includeUnchanged), nil
}

// DiffEntries computes deterministic file/dir deltas between before and after Entry sets.
func DiffEntries(beforeID, afterID, targetRoot string, before, after []Entry, includeUnchanged bool) DiffReport {
	bMap := make(map[string]Entry, len(before))
	for _, e := range before {
		bMap[e.RelPath] = e
	}
	aMap := make(map[string]Entry, len(after))
	for _, e := range after {
		aMap[e.RelPath] = e
	}
	allPaths := make(map[string]struct{}, len(bMap)+len(aMap))
	for p := range bMap {
		allPaths[p] = struct{}{}
	}
	for p := range aMap {
		allPaths[p] = struct{}{}
	}
	keys := make([]string, 0, len(allPaths))
	for p := range allPaths {
		keys = append(keys, p)
	}
	sort.Strings(keys)

	var diffs []DiffEntry
	changed := 0
	for _, p := range keys {
		b, hasB := bMap[p]
		a, hasA := aMap[p]
		var d DiffEntry
		d.RelPath = p
		switch {
		case !hasB && hasA:
			d.AfterType = a.Type
			d.AfterSHA256 = a.SHA256
			d.AfterMode = a.Mode
			d.Recoverable = a.Recoverable
			if a.Type == EntryUnsupported {
				d.Change = DiffUnsupported
				d.Note = a.Note
			} else {
				d.Change = DiffCreated
			}
			changed++
		case hasB && !hasA:
			d.BeforeType = b.Type
			d.BeforeSHA256 = b.SHA256
			d.BeforeMode = b.Mode
			d.Recoverable = b.Recoverable
			d.Change = DiffDeleted
			changed++
		default:
			d.BeforeType = b.Type
			d.AfterType = a.Type
			d.BeforeSHA256 = b.SHA256
			d.AfterSHA256 = a.SHA256
			d.BeforeMode = b.Mode
			d.AfterMode = a.Mode
			d.Recoverable = b.Recoverable && a.Recoverable
			switch {
			case a.Type == EntryUnsupported || b.Type == EntryUnsupported:
				if a.Type != b.Type || a.Mode != b.Mode {
					d.Change = DiffUnsupported
					d.Note = a.Note
					changed++
				} else {
					d.Change = DiffUnchanged
				}
			case b.Type != a.Type || b.SHA256 != a.SHA256:
				d.Change = DiffModified
				changed++
			case b.Mode != a.Mode:
				d.Change = DiffModeChanged
				changed++
			default:
				d.Change = DiffUnchanged
			}
		}
		if d.Change != DiffUnchanged || includeUnchanged {
			diffs = append(diffs, d)
		}
	}

	return DiffReport{
		BeforeSnapshotID: beforeID,
		AfterSnapshotID:  afterID,
		TargetRoot:       targetRoot,
		ChangedCount:     changed,
		Entries:          diffs,
		CausalityNote:    "Diff reports observed local filesystem deltas only and does not assign exclusive causal attribution when concurrent processes share write access.",
	}
}

func sameNormPath(a, b string) bool {
	return comparablePath(a) == comparablePath(b)
}

func comparablePath(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func pathsOverlap(a, b string) bool {
	ac := comparablePath(a)
	bc := comparablePath(b)
	sep := string(filepath.Separator)
	aTrim := strings.TrimSuffix(ac, sep)
	bTrim := strings.TrimSuffix(bc, sep)
	if ac == bc {
		return true
	}
	return strings.HasPrefix(ac, bTrim+sep) || strings.HasPrefix(bc, aTrim+sep)
}
