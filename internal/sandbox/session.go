package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// SessionRecordSchemaVersion is the persisted session record schema.
const SessionRecordSchemaVersion = 1

// SessionRecord is the durable evidence of one execution session. It binds the session to the
// profile digest, executable, supervisor identity and cleanup status so an interrupted run can
// be inspected and its owned resources recovered.
type SessionRecord struct {
	SchemaVersion int    `json:"schema_version"`
	SessionID     string `json:"session_id"`
	CreatedUTC    string `json:"created_utc"`
	UpdatedUTC    string `json:"updated_utc"`
	State         string `json:"state"`
	ReasonCode    string `json:"reason_code,omitempty"`
	Detail        string `json:"detail,omitempty"`

	ProfileName   string `json:"profile_name"`
	ProfileDigest string `json:"profile_digest"`
	Executable    string `json:"executable"`
	ArgsDigest    string `json:"args_digest"`
	NetworkMode   string `json:"network_mode"`

	SupervisorPID   int    `json:"supervisor_pid"`
	SupervisorStart uint64 `json:"supervisor_start_ticks,omitempty"`
	BootID          string `json:"boot_id,omitempty"`
	WorkloadPID     int    `json:"workload_pid,omitempty"`

	ExitCode  int    `json:"exit_code"`
	Confined  bool   `json:"confined"`
	Started   bool   `json:"started"`
	Leftover  int    `json:"leftover_processes"`
	CleanupOK bool   `json:"cleanup_complete"`
	TmpDir    string `json:"tmp_dir,omitempty"`

	BoundaryEvidence json.RawMessage `json:"boundary_evidence,omitempty"`
}

// UpdateSessionState is a bounded, validated state transition request.
type UpdateSessionState struct {
	State       string
	ReasonCode  string
	Detail      string
	ExitCode    int
	Confined    bool
	Started     bool
	Leftover    int
	CleanupOK   bool
	WorkloadPID int
}

var sessionMu sync.Mutex

func sessionDir(stateDir string) string {
	return filepath.Join(stateDir, "sessions")
}

func sessionPath(stateDir, id string) string {
	return filepath.Join(sessionDir(stateDir), id+".json")
}

// validSessionID keeps untrusted identifiers out of filesystem paths.
func validSessionID(id string) bool {
	if !strings.HasPrefix(id, "kvs-") || len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// WriteSession persists a session record atomically with owner-only permissions.
func WriteSession(stateDir string, rec SessionRecord) error {
	if stateDir == "" {
		return errors.New("session state directory is required")
	}
	if !validSessionID(rec.SessionID) {
		return fmt.Errorf("invalid session id %q", rec.SessionID)
	}
	sessionMu.Lock()
	defer sessionMu.Unlock()

	dir := sessionDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create session directory: %w", err)
	}
	rec.SchemaVersion = SessionRecordSchemaVersion
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if rec.CreatedUTC == "" {
		rec.CreatedUTC = now
	}
	rec.UpdatedUTC = now

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encode session record: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".session-*")
	if err != nil {
		return fmt.Errorf("create temporary session file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod session file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write session file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync session file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close session file: %w", err)
	}
	if err := os.Rename(tmpName, sessionPath(stateDir, rec.SessionID)); err != nil {
		return fmt.Errorf("commit session record: %w", err)
	}
	return nil
}

// LoadSession reads and validates one session record.
func LoadSession(stateDir, id string) (SessionRecord, error) {
	var rec SessionRecord
	if !validSessionID(id) {
		return rec, fmt.Errorf("invalid session id %q", id)
	}
	data, err := os.ReadFile(sessionPath(stateDir, id))
	if err != nil {
		return rec, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return rec, fmt.Errorf("decode session record: %w", err)
	}
	if rec.SchemaVersion != SessionRecordSchemaVersion {
		return rec, fmt.Errorf("unsupported session schema %d", rec.SchemaVersion)
	}
	return rec, nil
}

// ListSessions returns all session records, newest first.
func ListSessions(stateDir string) ([]SessionRecord, error) {
	entries, err := os.ReadDir(sessionDir(stateDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]SessionRecord, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		rec, err := LoadSession(stateDir, id)
		if err != nil {
			continue // a corrupt record is skipped here and reported by inspect
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedUTC > out[j].CreatedUTC })
	return out, nil
}

// UpdateSession applies a bounded state update to an existing record.
func UpdateSession(stateDir, id string, upd UpdateSessionState) (SessionRecord, error) {
	rec, err := LoadSession(stateDir, id)
	if err != nil {
		return rec, err
	}
	if upd.State != "" {
		rec.State = upd.State
	}
	if upd.ReasonCode != "" {
		rec.ReasonCode = upd.ReasonCode
	}
	if upd.Detail != "" {
		rec.Detail = upd.Detail
	}
	rec.ExitCode = upd.ExitCode
	rec.Confined = rec.Confined || upd.Confined
	rec.Started = rec.Started || upd.Started
	rec.Leftover = upd.Leftover
	if upd.CleanupOK {
		rec.CleanupOK = true
	}
	if upd.WorkloadPID != 0 {
		rec.WorkloadPID = upd.WorkloadPID
	}
	if err := WriteSession(stateDir, rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// OwnershipVerified reports whether a session's supervisor process is still the same process
// (same pid, same kernel start ticks, same boot).
func OwnershipVerified(rec SessionRecord) (bool, string) {
	if rec.SupervisorPID <= 0 {
		return false, "session has no recorded supervisor pid"
	}
	boot := KernelBootID()
	if rec.BootID != "" && boot != "" && rec.BootID != boot {
		return false, "session belongs to a previous boot"
	}
	if rec.SupervisorStart == 0 {
		return false, "session has no recorded supervisor start time; ownership cannot be verified"
	}
	got, err := ProcessStartTicks(rec.SupervisorPID)
	if err != nil {
		return false, "supervisor process is not running"
	}
	if got != rec.SupervisorStart {
		return false, "supervisor pid was reused by another process"
	}
	return true, ""
}

// StopSession terminates a verified-owned session's supervisor. It refuses when ownership
// cannot be proven, so a stale record can never kill an unrelated process.
func StopSession(stateDir, id string) (SessionRecord, error) {
	rec, err := LoadSession(stateDir, id)
	if err != nil {
		return rec, err
	}
	ok, why := OwnershipVerified(rec)
	if !ok {
		return rec, fmt.Errorf("refusing to stop %s: %s", id, why)
	}
	if err := TerminateProcess(rec.SupervisorPID, rec.SupervisorStart); err != nil {
		return rec, err
	}
	rec.State = StateTerminating
	rec.ReasonCode = ReasonCanceled
	if err := WriteSession(stateDir, rec); err != nil {
		return rec, err
	}
	return rec, nil
}
