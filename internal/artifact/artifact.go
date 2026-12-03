// Package artifact implements exact artifact identity, streaming digest
// verification, a content-addressed verified-artifact store, and a bounded
// HTTPS downloader.
//
// Scope: KERNVEIL verifies that bytes match an expected digest. That is an
// integrity statement about those bytes, not a statement that the package is
// safe, that the publisher is honest, or that a later read cannot be modified by
// the same user. Only the standard library's cryptographic primitives are used.
package artifact

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/netguard"
)

const (
	AlgorithmSHA256 = "sha256"
	AlgorithmSHA512 = "sha512"
	AlgorithmSHA1   = "sha1"

	// DefaultMaxBytes bounds a single artifact read (2 GiB) when no explicit bound is set.
	DefaultMaxBytes int64 = 2 << 30
	// MaxMetadataDigestLength bounds accepted digest strings.
	MaxMetadataDigestLength = 256
)

var (
	ErrNoExpectedDigest  = errors.New("artifact verification requires at least one expected digest")
	ErrUnsupportedDigest = errors.New("unsupported artifact digest algorithm")
	ErrMalformedDigest   = errors.New("malformed artifact digest")
	ErrDigestMismatch    = errors.New("artifact digest mismatch")
	ErrSizeMismatch      = errors.New("artifact size mismatch")
	ErrTooLarge          = errors.New("artifact exceeds configured size bound")
	ErrArtifactEmpty     = errors.New("artifact is empty")
	ErrHostNotApproved   = errors.New("artifact download host is not approved")
	ErrInsecureTransport = errors.New("artifact download requires https")
	ErrHTTPStatus        = errors.New("artifact download returned a non-success status")
)

// Digest is one validated digest value. Hex always holds lowercase hex.
type Digest struct {
	Algorithm string `json:"algorithm"`
	Hex       string `json:"hex"`
}

// String renders the canonical "algorithm:hex" form.
func (d Digest) String() string { return d.Algorithm + ":" + d.Hex }

// Rank returns the relative strength used for Subresource-Integrity style
// "strongest algorithm wins" selection. Unknown algorithms rank 0.
func (d Digest) Rank() int {
	switch d.Algorithm {
	case AlgorithmSHA512:
		return 3
	case AlgorithmSHA256:
		return 2
	case AlgorithmSHA1:
		return 1
	default:
		return 0
	}
}

// ParseDigest parses "algorithm:hex" for a supported algorithm.
func ParseDigest(s string) (Digest, error) {
	raw := strings.TrimSpace(s)
	if raw == "" || len(raw) > MaxMetadataDigestLength {
		return Digest{}, ErrMalformedDigest
	}
	algo, hexPart, ok := strings.Cut(raw, ":")
	if !ok {
		return Digest{}, fmt.Errorf("%w: missing algorithm separator in %q", ErrMalformedDigest, raw)
	}
	return newDigest(strings.ToLower(strings.TrimSpace(algo)), strings.TrimSpace(hexPart))
}

// ParseDigests parses a list of "algorithm:hex" values.
func ParseDigests(values []string) ([]Digest, error) {
	out := make([]Digest, 0, len(values))
	for _, v := range values {
		d, err := ParseDigest(v)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// ParseSRI parses npm/PyPI Subresource-Integrity-style metadata such as
// "sha512-<base64> sha256-<base64>". Multiple whitespace-separated hashes are
// supported; malformed or unsupported entries are rejected rather than skipped.
func ParseSRI(s string) ([]Digest, error) {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return nil, fmt.Errorf("%w: empty SRI value", ErrMalformedDigest)
	}
	if len(fields) > 8 {
		return nil, fmt.Errorf("%w: too many SRI digests", ErrMalformedDigest)
	}
	out := make([]Digest, 0, len(fields))
	for _, f := range fields {
		algo, b64, ok := strings.Cut(f, "-")
		if !ok {
			return nil, fmt.Errorf("%w: missing SRI separator in %q", ErrMalformedDigest, f)
		}
		algo = strings.ToLower(strings.TrimSpace(algo))
		if _, err := rankFor(algo); err != nil {
			return nil, err
		}
		raw, err := decodeBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedDigest, err)
		}
		d, err := newDigest(algo, hex.EncodeToString(raw))
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func decodeBase64(s string) ([]byte, error) {
	if s == "" || len(s) > 256 {
		return nil, errors.New("invalid base64 digest length")
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func newDigest(algo, hexPart string) (Digest, error) {
	rank, err := rankFor(algo)
	if err != nil {
		return Digest{}, err
	}
	expLen := 64
	if rank == 3 {
		expLen = 128
	} else if rank == 1 {
		expLen = 40
	}
	lower := strings.ToLower(strings.TrimSpace(hexPart))
	if len(lower) != expLen {
		return Digest{}, fmt.Errorf("%w: %s digest must be %d hex characters", ErrMalformedDigest, algo, expLen)
	}
	if _, err := hex.DecodeString(lower); err != nil {
		return Digest{}, fmt.Errorf("%w: %v", ErrMalformedDigest, err)
	}
	return Digest{Algorithm: algo, Hex: lower}, nil
}

func rankFor(algo string) (int, error) {
	switch algo {
	case AlgorithmSHA512:
		return 3, nil
	case AlgorithmSHA256:
		return 2, nil
	case AlgorithmSHA1:
		return 1, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnsupportedDigest, algo)
	}
}

// Expected describes the integrity requirements for one artifact.
type Expected struct {
	Digests []Digest `json:"digests"`
	// Size, when > 0, must match the artifact exactly.
	Size int64 `json:"size,omitempty"`
	// MaxBytes bounds the read; zero uses DefaultMaxBytes.
	MaxBytes int64 `json:"max_bytes,omitempty"`
}

// Result is the measured identity of verified bytes.
type Result struct {
	Size    int64             `json:"size"`
	Digests map[string]string `json:"digests"`
}

// Strongest returns the digest of the strongest computed algorithm.
func (r Result) Strongest() (Digest, bool) {
	best := 0
	var out Digest
	algos := make([]string, 0, len(r.Digests))
	for a := range r.Digests {
		algos = append(algos, a)
	}
	sort.Strings(algos)
	for _, a := range algos {
		rank, err := rankFor(a)
		if err != nil || rank <= best {
			continue
		}
		best = rank
		out = Digest{Algorithm: a, Hex: r.Digests[a]}
	}
	return out, best > 0
}

// VerifyFile verifies a local file against expected digests and size.
func VerifyFile(path string, exp Expected) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	return VerifyReader(f, exp)
}

// VerifyReader streams r once, computing every supported digest, and enforces the
// declared size and maximum read bound. It never buffers the whole artifact.
func VerifyReader(r io.Reader, exp Expected) (Result, error) {
	if len(exp.Digests) == 0 {
		return Result{}, ErrNoExpectedDigest
	}
	algorithms := map[string]hash.Hash{}
	for _, d := range exp.Digests {
		if _, err := rankFor(d.Algorithm); err != nil {
			return Result{}, err
		}
		if _, ok := algorithms[d.Algorithm]; ok {
			continue
		}
		switch d.Algorithm {
		case AlgorithmSHA256:
			algorithms[d.Algorithm] = sha256.New()
		case AlgorithmSHA512:
			algorithms[d.Algorithm] = sha512.New()
		case AlgorithmSHA1:
			algorithms[d.Algorithm] = sha1.New()
		}
	}
	writers := make([]io.Writer, 0, len(algorithms))
	for _, h := range algorithms {
		writers = append(writers, h)
	}
	maxBytes := exp.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if exp.Size > 0 && exp.Size > maxBytes {
		maxBytes = exp.Size
	}
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	n, err := io.Copy(io.MultiWriter(writers...), limited)
	if err != nil {
		return Result{Size: n}, err
	}
	if n > maxBytes {
		return Result{Size: n}, fmt.Errorf("%w: read exceeded %d bytes", ErrTooLarge, maxBytes)
	}
	if n == 0 {
		return Result{Size: 0}, ErrArtifactEmpty
	}
	if exp.Size > 0 && n != exp.Size {
		return Result{Size: n}, fmt.Errorf("%w: got %d bytes, want %d", ErrSizeMismatch, n, exp.Size)
	}

	computed := make(map[string]string, len(algorithms))
	for algo, h := range algorithms {
		computed[algo] = hex.EncodeToString(h.Sum(nil))
	}
	res := Result{Size: n, Digests: computed}

	strongest := 0
	for _, d := range exp.Digests {
		if r := d.Rank(); r > strongest {
			strongest = r
		}
	}
	for _, d := range exp.Digests {
		if d.Rank() != strongest {
			continue
		}
		got := computed[d.Algorithm]
		if subtle.ConstantTimeCompare([]byte(got), []byte(d.Hex)) == 1 {
			return res, nil
		}
	}
	return res, fmt.Errorf("%w: no %s digest matched", ErrDigestMismatch, algorithmName(strongest))
}

func algorithmName(rank int) string {
	switch rank {
	case 3:
		return AlgorithmSHA512
	case 2:
		return AlgorithmSHA256
	default:
		return AlgorithmSHA1
	}
}

// Store is a content-addressed artifact store rooted at a private directory.
type Store struct {
	root string
}

// Open creates or opens a content-addressed store with owner-only permissions.
func Open(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("artifact store root is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve artifact store root: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("create artifact store: %w", err)
	}
	return &Store{root: abs}, nil
}

// Root returns the absolute store root.
func (s *Store) Root() string { return s.root }

// Path returns the content address for a digest. The digest must already be validated.
func (s *Store) Path(d Digest) (string, error) {
	if _, err := newDigest(d.Algorithm, d.Hex); err != nil {
		return "", err
	}
	return filepath.Join(s.root, d.Algorithm, d.Hex[:2], d.Hex), nil
}

// Put streams r into the store, verifies it, and only then atomically publishes it
// at its content address. Partial or mismatched content is never published.
func (s *Store) Put(r io.Reader, exp Expected) (Result, Digest, error) {
	if len(exp.Digests) == 0 {
		return Result{}, Digest{}, ErrNoExpectedDigest
	}
	// Buffer to a private temp file so verification and storage share one read.
	dir := filepath.Join(s.root, "tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Result{}, Digest{}, fmt.Errorf("create artifact temp dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "artifact-*")
	if err != nil {
		return Result{}, Digest{}, fmt.Errorf("create temp artifact: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	hashers := newHashers(exp.Digests)
	writers := make([]io.Writer, 0, len(hashers)+1)
	writers = append(writers, tmp)
	for _, h := range hashers {
		writers = append(writers, h)
	}
	maxBytes := exp.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	n, err := io.Copy(io.MultiWriter(writers...), limited)
	if err != nil {
		cleanup()
		return Result{Size: n}, Digest{}, err
	}
	if n > maxBytes {
		cleanup()
		return Result{Size: n}, Digest{}, fmt.Errorf("%w: read exceeded %d bytes", ErrTooLarge, maxBytes)
	}
	if n == 0 {
		cleanup()
		return Result{Size: 0}, Digest{}, ErrArtifactEmpty
	}
	if exp.Size > 0 && n != exp.Size {
		cleanup()
		return Result{Size: n}, Digest{}, fmt.Errorf("%w: got %d bytes, want %d", ErrSizeMismatch, n, exp.Size)
	}
	computed := make(map[string]string, len(hashers))
	for algo, h := range hashers {
		computed[algo] = hex.EncodeToString(h.Sum(nil))
	}
	res := Result{Size: n, Digests: computed}

	strongest := 0
	for _, d := range exp.Digests {
		if r := d.Rank(); r > strongest {
			strongest = r
		}
	}
	matched := false
	for _, d := range exp.Digests {
		if d.Rank() != strongest {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(computed[d.Algorithm]), []byte(d.Hex)) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		cleanup()
		return res, Digest{}, fmt.Errorf("%w: no %s digest matched", ErrDigestMismatch, algorithmName(strongest))
	}

	addr := Digest{Algorithm: algorithmName(strongest), Hex: computed[algorithmName(strongest)]}
	finalPath, err := s.Path(addr)
	if err != nil {
		cleanup()
		return res, Digest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(finalPath), 0o700); err != nil {
		cleanup()
		return res, Digest{}, fmt.Errorf("create artifact address dir: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return res, Digest{}, fmt.Errorf("sync temp artifact: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return res, Digest{}, fmt.Errorf("close temp artifact: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = os.Remove(tmpName)
		return res, Digest{}, fmt.Errorf("set artifact permissions: %w", err)
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		_ = os.Remove(tmpName)
		return res, Digest{}, fmt.Errorf("publish artifact: %w", err)
	}
	return res, addr, nil
}

func newHashers(digests []Digest) map[string]hash.Hash {
	out := map[string]hash.Hash{}
	for _, d := range digests {
		if _, ok := out[d.Algorithm]; ok {
			continue
		}
		switch d.Algorithm {
		case AlgorithmSHA256:
			out[d.Algorithm] = sha256.New()
		case AlgorithmSHA512:
			out[d.Algorithm] = sha512.New()
		case AlgorithmSHA1:
			out[d.Algorithm] = sha1.New()
		}
	}
	return out
}

// Verify re-checks stored bytes against the digest encoded in their address.
func (s *Store) Verify(d Digest) (Result, error) {
	p, err := s.Path(d)
	if err != nil {
		return Result{}, err
	}
	return VerifyFile(p, Expected{Digests: []Digest{d}})
}

// OpenVerified opens stored bytes after re-verifying their content address.
func (s *Store) OpenVerified(d Digest) (*os.File, Result, error) {
	p, err := s.Path(d)
	if err != nil {
		return nil, Result{}, err
	}
	res, err := VerifyFile(p, Expected{Digests: []Digest{d}})
	if err != nil {
		return nil, res, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, res, err
	}
	return f, res, nil
}

// Fetcher performs bounded, host-restricted HTTPS artifact downloads.
type Fetcher struct {
	client       *http.Client
	allowedHosts map[string]struct{}
	allowHTTP    bool
	maxBytes     int64
}

// NewFetcher builds a downloader restricted to the approved hosts. An empty host
// list is treated as a configuration error at call time (nothing is downloadable).
func NewFetcher(allowedHosts []string, allowHTTP bool, timeout time.Duration) *Fetcher {
	hosts := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm != "" {
			hosts[norm] = struct{}{}
		}
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	allowLoopback := allowHTTP && len(hosts) > 0
	for h := range hosts {
		if !netguard.IsExplicitLoopbackHost(h) {
			allowLoopback = false
			break
		}
	}
	f := &Fetcher{allowedHosts: hosts, allowHTTP: allowHTTP, maxBytes: DefaultMaxBytes}
	f.client = &http.Client{
		Timeout:   timeout,
		Transport: netguard.NewHTTPTransport(allowLoopback, timeout),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("%w: too many redirects", ErrHostNotApproved)
			}
			host := strings.ToLower(req.URL.Hostname())
			if _, ok := f.allowedHosts[host]; !ok {
				return fmt.Errorf("%w: redirect to %q", ErrHostNotApproved, host)
			}
			if req.URL.Scheme != "https" && !f.allowHTTP {
				return ErrInsecureTransport
			}
			return nil
		},
	}
	return f
}

// SetMaxBytes bounds the artifact size accepted by this fetcher.
func (f *Fetcher) SetMaxBytes(n int64) {
	if n > 0 {
		f.maxBytes = n
	}
}

// FetchToStore downloads rawURL, verifies it against exp, and stores verified bytes.
// The response body is streamed; no full-artifact buffering occurs.
func (f *Fetcher) FetchToStore(ctx context.Context, rawURL string, exp Expected, st *Store) (Result, Digest, error) {
	if st == nil {
		return Result{}, Digest{}, errors.New("artifact store is required")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return Result{}, Digest{}, fmt.Errorf("invalid artifact URL %q", rawURL)
	}
	if u.User != nil {
		return Result{}, Digest{}, errors.New("artifact URL must not embed credentials")
	}
	if u.Scheme != "https" && !(f.allowHTTP && u.Scheme == "http") {
		return Result{}, Digest{}, ErrInsecureTransport
	}
	host := strings.ToLower(u.Hostname())
	if len(f.allowedHosts) == 0 {
		return Result{}, Digest{}, fmt.Errorf("%w: no hosts configured", ErrHostNotApproved)
	}
	if _, ok := f.allowedHosts[host]; !ok {
		return Result{}, Digest{}, fmt.Errorf("%w: %q", ErrHostNotApproved, host)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Result{}, Digest{}, err
	}
	req.Header.Set("User-Agent", "KERNVEIL-SupplyChain-Artifact/0.1")
	req.Header.Set("Accept", "application/octet-stream")

	resp, err := f.client.Do(req)
	if err != nil {
		return Result{}, Digest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, Digest{}, fmt.Errorf("%w: HTTP %d", ErrHTTPStatus, resp.StatusCode)
	}
	if exp.MaxBytes <= 0 {
		exp.MaxBytes = f.maxBytes
	}
	if exp.Size > 0 && resp.ContentLength >= 0 && resp.ContentLength != exp.Size {
		return Result{}, Digest{}, fmt.Errorf("%w: content-length %d, want %d", ErrSizeMismatch, resp.ContentLength, exp.Size)
	}
	return st.Put(io.LimitReader(resp.Body, exp.MaxBytes+1), exp)
}
