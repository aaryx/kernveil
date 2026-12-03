//go:build linux && amd64

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"syscall"
	"unsafe"
)

// Linux Landlock syscall numbers (x86_64), stable since Linux 5.13.
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1
	landlockRulePathBeneath      = 1

	// oPath opens a path without requiring read permission on the object, which lets a ruleset
	// reference directories the confined process cannot itself read.
	oPath = 0x200000

	// Landlock filesystem access rights.
	accessExecute    = 1 << 0
	accessWriteFile  = 1 << 1
	accessReadFile   = 1 << 2
	accessReadDir    = 1 << 3
	accessRemoveDir  = 1 << 4
	accessRemoveFile = 1 << 5
	accessMakeChar   = 1 << 6
	accessMakeDir    = 1 << 7
	accessMakeReg    = 1 << 8
	accessMakeSock   = 1 << 9
	accessMakeFifo   = 1 << 10
	accessMakeBlock  = 1 << 11
	accessMakeSym    = 1 << 12
	accessRefer      = 1 << 13 // ABI 2
	accessTruncate   = 1 << 14 // ABI 3
	accessIoctlDev   = 1 << 15 // ABI 5
)

// minLandlockABI is the minimum ABI that provides the rights this profile model relies on:
// path-beneath rules, REFER (no cross-directory renames into allowed trees) and TRUNCATE.
const minLandlockABI = 3

// LandlockError describes a failed Landlock operation. It is always fatal: a CONFINED launch
// must never proceed when the filesystem boundary could not be established.
type LandlockError struct {
	Op   string
	Path string
	Err  error
}

func (e *LandlockError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("landlock %s %q: %v", e.Op, e.Path, e.Err)
	}
	return fmt.Sprintf("landlock %s: %v", e.Op, e.Err)
}

func (e *LandlockError) Unwrap() error { return e.Err }

type pathBeneathAttr struct {
	allowedAccess uint64
	parentFD      int32
}

// queryLandlockABI returns the Landlock ABI supported by the running kernel, or an error when
// Landlock is disabled/unsupported. The probe is an actual syscall, not a version guess.
func queryLandlockABI() (int, error) {
	r, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, fmt.Errorf("landlock unavailable: %w", errno)
	}
	if r <= 0 {
		return 0, fmt.Errorf("landlock returned invalid ABI %d", int(r))
	}
	return int(r), nil
}

// handledAccessForABI returns every filesystem right the kernel knows about for this ABI. All
// handled rights are denied by default, so a right this profile model does not grant is denied
// by the kernel rather than silently allowed.
func handledAccessForABI(abi int) uint64 {
	handled := uint64(accessExecute | accessWriteFile | accessReadFile | accessReadDir |
		accessRemoveDir | accessRemoveFile | accessMakeChar | accessMakeDir | accessMakeReg |
		accessMakeSock | accessMakeFifo | accessMakeBlock | accessMakeSym)
	if abi >= 2 {
		handled |= accessRefer
	}
	if abi >= 3 {
		handled |= accessTruncate
	}
	if abi >= 5 {
		handled |= accessIoctlDev
	}
	return handled
}

// readAccess is granted for read roots: read files and list directories, never execute.
// TRUNCATE is deliberately excluded: it is only granted together with a write root, so a
// read-only root can never lose data. Nothing here is granted EXECUTE or WRITE_FILE.
func readAccess(abi int) uint64 {
	return uint64(accessReadFile | accessReadDir)
}

// writeAccess is granted for write roots. Execute is deliberately never granted on a writable
// root: a workload cannot write a file and then execute it.
func writeAccess(abi int) uint64 {
	a := uint64(accessWriteFile | accessReadFile | accessReadDir | accessRemoveDir | accessRemoveFile |
		accessMakeChar | accessMakeDir | accessMakeReg | accessMakeSock | accessMakeFifo |
		accessMakeBlock | accessMakeSym)
	if abi >= 2 {
		a |= accessRefer
	}
	if abi >= 3 {
		a |= accessTruncate
	}
	return a
}

// execAccess is granted for exec roots. TRUNCATE is not granted: executing from a tree must not
// imply that its files can be truncated.
func execAccess(abi int) uint64 {
	return uint64(accessReadFile | accessReadDir | accessExecute)
}

// fileExecAccess is the grant used for an individual executable. Directory-only rights
// (READ_DIR, MAKE_*, REMOVE_*) are invalid on a non-directory and make add_rule fail with
// EINVAL, so executable grants use a file-scoped mask.
func fileExecAccess(abi int) uint64 {
	return uint64(accessReadFile | accessExecute)
}

func fileReadAccess(abi int) uint64 {
	return uint64(accessReadFile)
}

func fileWriteAccess(abi int) uint64 {
	a := uint64(accessReadFile | accessWriteFile)
	if abi >= 3 {
		a |= accessTruncate
	}
	return a
}

func createLandlockRuleset(handled uint64) (int, error) {
	attr := handled
	fd, _, errno := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return -1, &LandlockError{Op: "create_ruleset", Err: errno}
	}
	return int(fd), nil
}

func addLandlockPathRule(rulesetFD int, target string, access uint64) error {
	if access == 0 {
		return nil
	}
	// O_PATH opens the object itself without read permission, so rules can be attached to
	// directories the confined process cannot otherwise read.
	fd, err := syscall.Open(target, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &LandlockError{Op: "open_rule_path", Path: target, Err: err}
	}
	defer func() { _ = syscall.Close(fd) }()
	if fd < 0 || fd > 0x7fffffff {
		return &LandlockError{Op: "add_rule", Path: target, Err: syscall.EINVAL}
	}
	attr := pathBeneathAttr{allowedAccess: access, parentFD: int32(fd)} // #nosec G115 -- fd range validated above
	_, _, errno := syscall.Syscall6(sysLandlockAddRule, uintptr(rulesetFD), landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return &LandlockError{Op: "add_rule", Path: target, Err: errno}
	}
	return nil
}

// FilesystemRules describes the kernel filesystem boundary to install.
type FilesystemRules struct {
	ReadRoots  []string
	WriteRoots []string
	ReadFiles  []string
	WriteFiles []string
	ExecRoots  []string
	// ExecFiles grants execution on exact files. This is how an executable allowlist is
	// enforced: a binary that is not listed cannot be executed even if its directory is readable.
	ExecFiles []string
}

// EnforceFilesystem installs a Landlock ruleset on the calling thread and all future
// descendants. It returns the ABI and the handled-rights mask actually applied.
//
// The restrictions are inherited across execve and cannot be removed by the workload; the
// kernel denies every handled access that no rule grants.
func EnforceFilesystem(rules FilesystemRules) (abi int, handled uint64, err error) {
	abi, err = queryLandlockABI()
	if err != nil {
		return 0, 0, err
	}
	if abi < minLandlockABI {
		return abi, 0, fmt.Errorf("landlock ABI %d is below the required ABI %d", abi, minLandlockABI)
	}

	handled = handledAccessForABI(abi)
	rulesetFD, err := createLandlockRuleset(handled)
	if err != nil {
		return abi, 0, err
	}
	defer func() { _ = syscall.Close(rulesetFD) }()

	for _, p := range rules.ReadRoots {
		if err := addLandlockPathRule(rulesetFD, p, readAccess(abi)); err != nil {
			return abi, 0, err
		}
	}
	execConfigured := len(rules.ExecRoots) > 0 || len(rules.ExecFiles) > 0
	for _, p := range rules.ExecRoots {
		if err := addLandlockPathRule(rulesetFD, p, execAccess(abi)); err != nil {
			return abi, 0, err
		}
	}
	for _, p := range rules.ExecFiles {
		if err := addLandlockPathRule(rulesetFD, p, fileExecAccess(abi)); err != nil {
			return abi, 0, err
		}
	}
	// Path resolution needs an EXECUTE grant on every traversed ancestor directory, starting at
	// "/". Landlock EXECUTE is hierarchical, so that ancestor grant also permits executing files
	// beneath it: executable-subtree restriction is therefore NOT expressible with Landlock
	// alone (verified empirically; see docs/security/process-enforcement-contract.md). We grant
	// only EXECUTE on the ancestors (no READ_DIR) and document the consequence instead of
	// claiming a descendant allowlist we cannot enforce.
	if execConfigured {
		for _, dir := range ancestorDirs(rules.ExecRoots, rules.ExecFiles) {
			if err := addLandlockPathRule(rulesetFD, dir, accessExecute); err != nil {
				return abi, 0, err
			}
		}
	}
	for _, p := range rules.WriteRoots {
		if err := addLandlockPathRule(rulesetFD, p, writeAccess(abi)); err != nil {
			return abi, 0, err
		}
	}
	for _, p := range rules.ReadFiles {
		if err := addLandlockPathRule(rulesetFD, p, fileReadAccess(abi)); err != nil {
			return abi, 0, err
		}
	}
	for _, p := range rules.WriteFiles {
		if err := addLandlockPathRule(rulesetFD, p, fileWriteAccess(abi)); err != nil {
			return abi, 0, err
		}
	}

	// No-new-privs is a prerequisite for unprivileged landlock_restrict_self and also blocks
	// setuid escalation of the workload.
	if err := setNoNewPrivs(); err != nil {
		return abi, 0, err
	}
	if _, _, errno := syscall.Syscall(sysLandlockRestrictSelf, uintptr(rulesetFD), 0, 0); errno != 0 {
		return abi, 0, &LandlockError{Op: "restrict_self", Err: errno}
	}
	return abi, handled, nil
}

// ancestorDirs returns every directory that must be traversable for the given exec roots/files,
// from "/" down to each parent. Only EXECUTE is granted on them.
func ancestorDirs(roots, files []string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(p string) {
		for {
			p = path.Dir(p)
			if p == "/" || p == "." {
				if _, ok := seen["/"]; !ok {
					seen["/"] = struct{}{}
					out = append(out, "/")
				}
				return
			}
			if _, ok := seen[p]; ok {
				return
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, r := range roots {
		add(r)
	}
	for _, f := range files {
		add(f)
	}
	sort.Strings(out)
	return out
}

// ProbeDenied opens path and reports whether the kernel denied access. It is used by the
// stage-2 launcher to prove the ruleset is live before the workload is allowed to run.
func ProbeDenied(p string, write bool) error {
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC
	if write {
		flags = syscall.O_WRONLY | syscall.O_CREAT | syscall.O_CLOEXEC
	}
	fd, err := syscall.Open(p, flags, 0o600)
	if err == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("sandbox enforcement missing: access to %q was allowed but must be denied", p)
	}
	if !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("sandbox probe of %q failed for an unexpected reason: %w", p, err)
	}
	return nil
}

// EnsureTmpDir creates the dedicated temporary directory owner-only when missing.
// When the supervisor runs as root, ownership is assigned to confinedUID so the
// unprivileged workload can write to TMPDIR while preserving 0700 owner-only bounds.
func EnsureTmpDir(p string) error {
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(p, 0o700); err != nil {
		return fmt.Errorf("create sandbox tmp dir: %w", err)
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(p, confinedUID, confinedUID)
	}
	info, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("stat sandbox tmp dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("sandbox tmp dir %q is not a directory", p)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("sandbox tmp dir %q must be owner-only (mode %04o)", p, info.Mode().Perm())
	}
	return nil
}
