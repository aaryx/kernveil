package identity

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kernveil/kernveil/internal/keyring"
)

const (
	SessionSchemaVersion  = 1
	SessionSignatureCtx   = "kernveil-session-v1"
	MaxSessionLifetime    = 24 * time.Hour
	MaxSessionRecordBytes = 64 * 1024

	// Allowed authorization domains prevent session confusion across subsystems.
	DomainMCP           = "mcp_tool_call"
	DomainInstaller     = "installer_apply"
	DomainConfinedExec  = "confined_exec"
	DomainAdminApproval = "admin_approval"

	SessionCreated    = "CREATED"
	SessionActive     = "ACTIVE"
	SessionExpired    = "EXPIRED"
	SessionRevoked    = "REVOKED"
	SessionTerminated = "TERMINATED"
	SessionInvalid    = "INVALID"
)

var (
	ErrSessionInvalid       = errors.New("session identity is invalid or corrupt")
	ErrSessionNotFound      = errors.New("session identity not found")
	ErrSessionExpired       = errors.New("session identity is expired")
	ErrSessionRevoked       = errors.New("session identity is revoked")
	ErrSessionTerminated    = errors.New("session identity is terminated")
	ErrSessionDomain        = errors.New("session authorization domain mismatch")
	ErrSessionPolicy        = errors.New("session policy digest mismatch")
	ErrSessionUnauth        = errors.New("session cryptographic signature verification failed")
	ErrSessionClockRollback = errors.New("system clock rolled back past recorded session time")
)

// SessionIdentity binds a runtime execution session to a principal, issuer,
// authorization domain, execution mode, policy digest, optional sandbox profile,
// bounded lifetime, and optional Ed25519ctx signature.
type SessionIdentity struct {
	SchemaVersion        int    `json:"schema_version"`
	SessionID            string `json:"session_id"`
	Principal            string `json:"principal"`
	Issuer               string `json:"issuer,omitempty"`
	KeyID                string `json:"key_id,omitempty"`
	Mode                 string `json:"mode"`
	Domain               string `json:"domain"`
	PolicyDigest         string `json:"policy_digest"`
	SandboxProfileDigest string `json:"sandbox_profile_digest,omitempty"`
	CreatedAtUTC         string `json:"created_at_utc"`
	ExpiresAtUTC         string `json:"expires_at_utc"`
	UpdatedAtUTC         string `json:"updated_at_utc"`
	State                string `json:"state"`
	RevokedReason        string `json:"revoked_reason,omitempty"`
	Authenticated        bool   `json:"authenticated"`
	Algorithm            string `json:"algorithm,omitempty"`
	SignatureB64         string `json:"signature_b64,omitempty"`
}

// NewSessionID generates an unpredictable session ID prefixed with "kvs-".
func NewSessionID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	return "kvs-" + hex.EncodeToString(b[:]), nil
}

// ValidDomain reports whether domain is one of the segregated KERNVEIL session domains.
func ValidDomain(domain string) bool {
	switch domain {
	case DomainMCP, DomainInstaller, DomainConfinedExec, DomainAdminApproval:
		return true
	default:
		return false
	}
}

// ValidSessionID reports whether id matches the local safe session identifier grammar.
func ValidSessionID(id string) bool {
	if !strings.HasPrefix(id, "kvs-") || len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kvs-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func canonicalSessionPayload(s SessionIdentity) ([]byte, error) {
	m := map[string]any{
		"schema_version":         s.SchemaVersion,
		"session_id":             s.SessionID,
		"principal":              s.Principal,
		"issuer":                 s.Issuer,
		"mode":                   s.Mode,
		"domain":                 s.Domain,
		"policy_digest":          s.PolicyDigest,
		"sandbox_profile_digest": s.SandboxProfileDigest,
		"created_at_utc":         s.CreatedAtUTC,
		"expires_at_utc":         s.ExpiresAtUTC,
	}
	return MarshalCanonical(m)
}

// SessionStore provides durable, atomic persistence and lifecycle enforcement for SessionIdentity.
type SessionStore struct {
	mu  sync.Mutex
	dir string
}

// OpenSessionStore opens a durable session identity store rooted at dir.
func OpenSessionStore(dir string) (*SessionStore, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("session store directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return &SessionStore{dir: abs}, nil
}

func (s *SessionStore) sessionsDir() string    { return filepath.Join(s.dir, "identity-sessions") }
func (s *SessionStore) clockFloorPath() string { return filepath.Join(s.dir, "clock-floor.json") }
func (s *SessionStore) lockPath() string       { return filepath.Join(s.dir, ".session-store.lock") }

func (s *SessionStore) recordPath(id string) (string, error) {
	if !ValidSessionID(id) {
		return "", fmt.Errorf("%w: invalid id %q", ErrSessionInvalid, id)
	}
	return filepath.Join(s.sessionsDir(), id+".json"), nil
}

// CreateSession initializes and persists a new session identity. When kr and issuer
// are provided, the session is cryptographically signed using Ed25519ctx and marked
// Authenticated=true; otherwise Authenticated=false (local correlation only).
func (s *SessionStore) CreateSession(req SessionIdentity, ttl time.Duration, kr *keyring.Store, now time.Time) (SessionIdentity, error) {
	if ttl <= 0 || ttl > MaxSessionLifetime {
		return SessionIdentity{}, fmt.Errorf("%w: session lifetime %s out of bounds (0, %s]", ErrSessionInvalid, ttl, MaxSessionLifetime)
	}
	if !ValidDomain(req.Domain) {
		return SessionIdentity{}, fmt.Errorf("%w: %q", ErrSessionDomain, req.Domain)
	}
	if strings.TrimSpace(req.Principal) == "" || strings.TrimSpace(req.Mode) == "" || strings.TrimSpace(req.PolicyDigest) == "" {
		return SessionIdentity{}, fmt.Errorf("%w: principal, mode, and policy_digest are required", ErrSessionInvalid)
	}
	if req.SessionID == "" {
		id, err := NewSessionID()
		if err != nil {
			return SessionIdentity{}, err
		}
		req.SessionID = id
	}
	if !ValidSessionID(req.SessionID) {
		return SessionIdentity{}, fmt.Errorf("%w: invalid session id %q", ErrSessionInvalid, req.SessionID)
	}

	nowUTC := now.UTC()
	req.SchemaVersion = SessionSchemaVersion
	req.CreatedAtUTC = nowUTC.Format(time.RFC3339Nano)
	req.ExpiresAtUTC = nowUTC.Add(ttl).Format(time.RFC3339Nano)
	req.UpdatedAtUTC = req.CreatedAtUTC
	req.State = SessionActive
	req.Authenticated = false
	req.Algorithm = ""
	req.SignatureB64 = ""

	if kr != nil && strings.TrimSpace(req.Issuer) != "" {
		canon, err := canonicalSessionPayload(req)
		if err != nil {
			return SessionIdentity{}, err
		}
		sig, keyRec, err := kr.Sign(req.Issuer, req.KeyID, SessionSignatureCtx, canon)
		if err != nil {
			return SessionIdentity{}, err
		}
		req.KeyID = keyRec.KeyID
		req.Algorithm = keyring.AlgorithmEd25519
		req.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
		req.Authenticated = true
	}

	if err := os.MkdirAll(s.sessionsDir(), 0o700); err != nil {
		return SessionIdentity{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return SessionIdentity{}, err
	}
	defer unlock()

	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return SessionIdentity{}, err
	}
	path, err := s.recordPath(req.SessionID)
	if err != nil {
		return SessionIdentity{}, err
	}
	raw, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return SessionIdentity{}, err
	}
	raw = append(raw, '\n')
	if err := writeAtomic(path, raw, 0o600); err != nil {
		return SessionIdentity{}, err
	}
	return req, nil
}

// Inspect returns the stored session record without silently resetting expired status.
func (s *SessionStore) Inspect(id string, now time.Time) (SessionIdentity, error) {
	path, err := s.recordPath(id)
	if err != nil {
		return SessionIdentity{}, err
	}
	raw, err := readBounded(path, MaxSessionRecordBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SessionIdentity{}, ErrSessionNotFound
		}
		return SessionIdentity{}, fmt.Errorf("%w: %v", ErrSessionInvalid, err)
	}
	var rec SessionIdentity
	if err := DecodeSessionIdentity(raw, &rec); err != nil {
		return SessionIdentity{}, fmt.Errorf("%w: %v", ErrSessionInvalid, err)
	}
	// Reflect expired state dynamically when wall clock has passed ExpiresAt.
	if rec.State == SessionActive || rec.State == SessionCreated {
		if exp, perr := time.Parse(time.RFC3339Nano, rec.ExpiresAtUTC); perr == nil && !now.UTC().Before(exp) {
			rec.State = SessionExpired
		}
	}
	return rec, nil
}

// List returns all valid persisted session identities ordered newest-first.
func (s *SessionStore) List(now time.Time) ([]SessionIdentity, error) {
	entries, err := os.ReadDir(s.sessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]SessionIdentity, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		rec, err := s.Inspect(id, now)
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtUTC > out[j].CreatedAtUTC })
	return out, nil
}

// Verify checks domain separation, policy binding, lifetime, revocation, monotonic clock floor,
// and cryptographic signature (when requireAuthenticated is true or the record carries a signature).
func (s *SessionStore) Verify(id, expectedDomain, expectedPolicyDigest string, kr *keyring.Store, requireAuthenticated bool, now time.Time) (SessionIdentity, error) {
	nowUTC := now.UTC()
	unlock, err := s.acquireLock()
	if err != nil {
		return SessionIdentity{}, err
	}
	defer unlock()

	if err := s.advanceClockFloorUnlocked(nowUTC); err != nil {
		return SessionIdentity{}, err
	}
	rec, err := s.Inspect(id, nowUTC)
	if err != nil {
		return SessionIdentity{}, err
	}
	if rec.State == SessionRevoked {
		return rec, ErrSessionRevoked
	}
	if rec.State == SessionTerminated {
		return rec, ErrSessionTerminated
	}
	if rec.State == SessionInvalid {
		return rec, ErrSessionInvalid
	}
	exp, err := time.Parse(time.RFC3339Nano, rec.ExpiresAtUTC)
	if err != nil {
		return rec, fmt.Errorf("%w: invalid expires_at_utc", ErrSessionInvalid)
	}
	created, err := time.Parse(time.RFC3339Nano, rec.CreatedAtUTC)
	if err != nil {
		return rec, fmt.Errorf("%w: invalid created_at_utc", ErrSessionInvalid)
	}
	if !nowUTC.Before(exp) || rec.State == SessionExpired {
		rec.State = SessionExpired
		return rec, ErrSessionExpired
	}
	if nowUTC.Before(created) {
		return rec, ErrSessionClockRollback
	}
	if expectedDomain != "" && rec.Domain != expectedDomain {
		return rec, fmt.Errorf("%w: got %q want %q", ErrSessionDomain, rec.Domain, expectedDomain)
	}
	if expectedPolicyDigest != "" && rec.PolicyDigest != expectedPolicyDigest {
		return rec, fmt.Errorf("%w: got %q want %q", ErrSessionPolicy, rec.PolicyDigest, expectedPolicyDigest)
	}

	if rec.SignatureB64 != "" || requireAuthenticated {
		if kr == nil || rec.SignatureB64 == "" || rec.Issuer == "" || rec.KeyID == "" {
			return rec, ErrSessionUnauth
		}
		sig, err := base64.StdEncoding.DecodeString(rec.SignatureB64)
		if err != nil {
			return rec, fmt.Errorf("%w: invalid signature base64", ErrSessionUnauth)
		}
		canon, err := canonicalSessionPayload(rec)
		if err != nil {
			return rec, err
		}
		if _, err := kr.Verify(rec.Issuer, rec.KeyID, rec.Algorithm, SessionSignatureCtx, canon, sig, false); err != nil {
			return rec, fmt.Errorf("%w: %v", ErrSessionUnauth, err)
		}
		rec.Authenticated = true
	}
	return rec, nil
}

// Transition updates session state atomically (e.g., REVOKED or TERMINATED).
func (s *SessionStore) Transition(id, newState, reason string, now time.Time) (SessionIdentity, error) {
	switch newState {
	case SessionRevoked, SessionTerminated, SessionExpired, SessionInvalid:
	default:
		return SessionIdentity{}, fmt.Errorf("%w: unsupported transition state %q", ErrSessionInvalid, newState)
	}
	path, err := s.recordPath(id)
	if err != nil {
		return SessionIdentity{}, err
	}
	if err := os.MkdirAll(s.sessionsDir(), 0o700); err != nil {
		return SessionIdentity{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return SessionIdentity{}, err
	}
	defer unlock()

	rec, err := s.Inspect(id, now)
	if err != nil {
		return SessionIdentity{}, err
	}
	// Terminal REVOKED/INVALID states cannot be relaxed back cleanly.
	if rec.State == SessionRevoked && newState != SessionRevoked {
		return rec, ErrSessionRevoked
	}
	rec.State = newState
	rec.UpdatedAtUTC = now.UTC().Format(time.RFC3339Nano)
	if reason != "" {
		rec.RevokedReason = reason
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return SessionIdentity{}, err
	}
	raw = append(raw, '\n')
	if err := writeAtomic(path, raw, 0o600); err != nil {
		return SessionIdentity{}, err
	}
	return rec, nil
}

// DecodeSessionIdentity parses and strictly validates a persisted SessionIdentity JSON document.
func DecodeSessionIdentity(raw []byte, dst *SessionIdentity) error {
	if len(raw) == 0 || len(raw) > MaxSessionRecordBytes {
		return ErrSessionInvalid
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing tokens after session record")
	}
	if dst.SchemaVersion != SessionSchemaVersion || !ValidSessionID(dst.SessionID) || !ValidDomain(dst.Domain) {
		return ErrSessionInvalid
	}
	return nil
}

type clockFloor struct {
	LastObservedUTC string `json:"last_observed_utc"`
}

func (s *SessionStore) advanceClockFloorUnlocked(now time.Time) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	path := s.clockFloorPath()
	raw, err := readBounded(path, 1024)
	if err == nil {
		var cf clockFloor
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if derr := dec.Decode(&cf); derr != nil {
			return fmt.Errorf("%w: corrupt clock floor", ErrSessionInvalid)
		}
		if prev, perr := time.Parse(time.RFC3339Nano, cf.LastObservedUTC); perr == nil {
			// Detect significant backward clock jumps (> 5s tolerance for jitter) and fail closed.
			if now.Add(5 * time.Second).Before(prev) {
				return ErrSessionClockRollback
			}
			if !now.After(prev) || now.Sub(prev) < time.Second {
				return nil
			}
		} else {
			return fmt.Errorf("%w: corrupt clock floor timestamp", ErrSessionInvalid)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	next, err := json.Marshal(clockFloor{LastObservedUTC: now.Format(time.RFC3339Nano)})
	if err != nil {
		return err
	}
	return writeAtomic(path, append(next, '\n'), 0o600)
}

func (s *SessionStore) acquireLock() (func(), error) {
	s.mu.Lock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	permRetries := 0
	for {
		f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d\n", os.Getpid())
			_ = f.Close()
			return func() {
				_ = os.Remove(s.lockPath())
				s.mu.Unlock()
			}, nil
		}
		if errors.Is(err, os.ErrPermission) && permRetries < 40 {
			permRetries++
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if !errors.Is(err, os.ErrExist) {
			s.mu.Unlock()
			return nil, err
		}
		if time.Now().After(deadline) {
			s.mu.Unlock()
			return nil, errors.New("session store lock timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("file exceeds max bounds")
	}
	return data, nil
}

func writeAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".sess-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	n, err := tmp.Write(data)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if n != len(data) {
		_ = tmp.Close()
		return io.ErrShortWrite
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	keep = true
	return nil
}
