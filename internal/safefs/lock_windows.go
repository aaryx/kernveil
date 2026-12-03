//go:build windows

package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errSharingViolation     = syscall.Errno(32)
	errLockViolation        = syscall.Errno(33)
	errIOIncomplete         = syscall.Errno(996)
	errMoreData             = syscall.Errno(234)
)

// FileLock represents an exclusive OS-level lock that automatically releases on process exit or crash.
type FileLock struct {
	file *os.File
}

// TryLockFile opens lockPath and acquires a non-blocking exclusive Win32 byte-range lock.
func TryLockFile(lockPath string) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		if callErr == errLockViolation || callErr == errSharingViolation {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("LockFileEx %s: %w", lockPath, callErr)
	}
	return &FileLock{file: f}, nil
}

// LockFile acquires an exclusive OS lock retrying until timeout.
func LockFile(lockPath string, timeout time.Duration) (*FileLock, error) {
	deadline := time.Now().Add(timeout)
	for {
		l, err := TryLockFile(lockPath)
		if err == nil {
			return l, nil
		}
		if !errors.Is(err, ErrLocked) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: timed out after %s", ErrLocked, timeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Close releases the OS lock and closes the handle.
func (l *FileLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	var ol syscall.Overlapped
	r1, _, callErr := procUnlockFileEx.Call(
		l.file.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	var unlockErr error
	if r1 == 0 && callErr != nil && callErr != syscall.Errno(0) && callErr != errIOIncomplete && callErr != errMoreData {
		unlockErr = callErr
	}
	closeErr := l.file.Close()
	l.file = nil
	return errors.Join(unlockErr, closeErr)
}
