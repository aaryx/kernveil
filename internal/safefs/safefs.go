// Package safefs provides traversal-bounded, atomic, synchronized, and cross-process
// coordinated filesystem primitives shared across KERNVEIL's persistence layers.
package safefs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

var (
	// ErrLocked indicates another live OS process already holds an exclusive advisory lock.
	ErrLocked = errors.New("safefs: resource locked by another active process")
	// ErrTooLarge indicates a file or payload exceeded its configured safety bound.
	ErrTooLarge = errors.New("safefs: payload exceeds maximum size bound")
)

// FaultHooks allows controlled fault injection in crash-durability tests.
// Production callers always pass nil.
type FaultHooks struct {
	BeforeSync   func() error
	BeforeClose  func() error
	BeforeRename func() error
	AfterRename  func() error
}

// SyncParentDir flushes directory-entry metadata for dir on POSIX filesystems.
// On Windows, directory handles cannot be fsync'd directly via Go stdlib; this
// returns nil on Windows while callers document Windows durability semantics separately.
func SyncParentDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("open parent dir for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	return errors.Join(syncErr, closeErr)
}

// WriteAtomicReplace writes data to a temporary file in target's parent directory,
// enforces permissions, checks short writes, fsyncs the file, closes cleanly,
// atomically renames over target, and synchronizes the parent directory on POSIX.
func WriteAtomicReplace(target string, data []byte, perm os.FileMode, tmpPrefix string) error {
	return WriteAtomicReplaceWithHooks(target, data, perm, tmpPrefix, nil)
}

// WriteAtomicReplaceWithHooks executes WriteAtomicReplace with optional fault hooks.
func WriteAtomicReplaceWithHooks(target string, data []byte, perm os.FileMode, tmpPrefix string, hooks *FaultHooks) error {
	dir := filepath.Dir(target)
	if tmpPrefix == "" {
		tmpPrefix = ".kv-tmp-*"
	}
	tmp, err := os.CreateTemp(dir, tmpPrefix)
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
	if hooks != nil && hooks.BeforeSync != nil {
		if herr := hooks.BeforeSync(); herr != nil {
			_ = tmp.Close()
			return herr
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if hooks != nil && hooks.BeforeClose != nil {
		if herr := hooks.BeforeClose(); herr != nil {
			_ = tmp.Close()
			return herr
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if hooks != nil && hooks.BeforeRename != nil {
		if herr := hooks.BeforeRename(); herr != nil {
			return herr
		}
	}
	var renErr error
	for attempt := 0; attempt < 10; attempt++ {
		renErr = os.Rename(tmpName, target)
		if renErr == nil {
			break
		}
		if !errors.Is(renErr, os.ErrPermission) {
			return renErr
		}
		time.Sleep(5 * time.Millisecond)
	}
	if renErr != nil {
		return renErr
	}
	keep = true
	if hooks != nil && hooks.AfterRename != nil {
		if herr := hooks.AfterRename(); herr != nil {
			return herr
		}
	}
	return SyncParentDir(dir)
}

// WriteExclusiveFile creates a brand-new file exclusively using O_CREATE|O_EXCL,
// writes data, syncs content, closes, and syncs the parent directory on POSIX.
// On error after file creation, if removeOnError is false (e.g. single-use claim tombstones),
// the partially created file stays on disk so future O_EXCL probes fail closed.
func WriteExclusiveFile(path string, data []byte, perm os.FileMode, removeOnError bool) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed && removeOnError {
			_ = os.Remove(path)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	n, werr := f.Write(data)
	if werr != nil {
		_ = f.Close()
		return werr
	}
	if n != len(data) {
		_ = f.Close()
		return io.ErrShortWrite
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		return serr
	}
	if cerr := f.Close(); cerr != nil {
		return cerr
	}
	if derr := SyncParentDir(filepath.Dir(path)); derr != nil {
		return derr
	}
	committed = true
	return nil
}

// ReadBoundedFile reads up to maxBytes from path, failing closed if exceeded.
func ReadBoundedFile(path string, maxBytes int64) ([]byte, error) {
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
		return nil, fmt.Errorf("%w (%d bytes limit)", ErrTooLarge, maxBytes)
	}
	return data, nil
}

// RejectDuplicateJSONKeys traverses raw JSON tokens and rejects any object containing duplicate keys.
func RejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkJSONUniqueKeys(dec); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func checkJSONUniqueKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := checkJSONUniqueKeys(dec); err != nil {
				return err
			}
		}
		if endTok, endErr := dec.Token(); endErr != nil || endTok != json.Delim('}') {
			return errors.New("unclosed JSON object")
		}
	case '[':
		for dec.More() {
			if err := checkJSONUniqueKeys(dec); err != nil {
				return err
			}
		}
		if endTok, endErr := dec.Token(); endErr != nil || endTok != json.Delim(']') {
			return errors.New("unclosed JSON array")
		}
	}
	return nil
}

// DecodeStrictJSON enforces bounds, unique keys, DisallowUnknownFields, and zero trailing tokens.
func DecodeStrictJSON(raw []byte, maxBytes int64, dst any) error {
	if len(raw) == 0 || (maxBytes > 0 && int64(len(raw)) > maxBytes) {
		return fmt.Errorf("%w: length %d", ErrTooLarge, len(raw))
	}
	if err := RejectDuplicateJSONKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data after JSON document")
	}
	return nil
}
