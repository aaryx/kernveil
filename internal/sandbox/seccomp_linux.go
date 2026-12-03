//go:build linux && amd64

package sandbox

import (
	"fmt"
	"syscall"
	"unsafe"
)

// prctl options and seccomp mode used by the reference monitor.
const (
	sysPrctl           = 157
	prSetNoNewPrivs    = 38
	prGetNoNewPrivs    = 39
	prSetSeccomp       = 22
	seccompModeFilter  = 2
	seccompRetAllow    = 0x7fff0000
	seccompRetErrno    = 0x00050000
	seccompRetKillProc = 0x80000000
	auditArchX8664     = 0xC000003E
	bpfLoadAbs         = 0x20
	bpfJumpEqual       = 0x15
	bpfReturn          = 0x06
	seccompDataNrOff   = 0
	seccompDataArchOff = 4
)

// deniedSyscallsV1 is a deliberately small, documented denylist. It removes capabilities a
// workload has no legitimate need for and that would otherwise widen the boundary. It is
// defence in depth, not the sandbox boundary: Landlock, namespaces, capability removal and
// network isolation are the boundary.
//
// Namespace-entry syscalls are denied so a workload cannot attempt to re-enter or create
// namespaces; capability removal independently prevents that from succeeding.
var deniedSyscallsV1 = []string{
	"ptrace", "process_vm_readv", "process_vm_writev",
	"kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
	"bpf", "perf_event_open", "userfaultfd",
	"add_key", "request_key", "keyctl",
	"mount", "umount2", "pivot_root", "chroot",
	"open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr",
	"swapon", "swapoff", "reboot",
	"sethostname", "setdomainname",
	"open_by_handle_at", "name_to_handle_at",
	"unshare", "setns",
	"io_uring_setup", "io_uring_enter", "io_uring_register",
	"acct", "quotactl", "nfsservctl", "vhangup", "iopl", "ioperm",
}

func deniedSyscallNumbers() ([]int, []string) {
	table := []struct {
		name string
		nr   int
	}{
		{"ptrace", 101}, {"process_vm_readv", 310}, {"process_vm_writev", 311},
		{"kexec_load", 246}, {"kexec_file_load", 320},
		{"init_module", 175}, {"finit_module", 313}, {"delete_module", 176},
		{"bpf", 321}, {"perf_event_open", 298}, {"userfaultfd", 323},
		{"add_key", 248}, {"request_key", 249}, {"keyctl", 250},
		{"mount", 165}, {"umount2", 166}, {"pivot_root", 155}, {"chroot", 161},
		{"open_tree", 428}, {"move_mount", 429}, {"fsopen", 430},
		{"fsconfig", 431}, {"fsmount", 432}, {"fspick", 433}, {"mount_setattr", 442},
		{"swapon", 167}, {"swapoff", 168}, {"reboot", 169},
		{"sethostname", 170}, {"setdomainname", 171},
		{"open_by_handle_at", 304}, {"name_to_handle_at", 303},
		{"unshare", 272}, {"setns", 308},
		{"io_uring_setup", 425}, {"io_uring_enter", 426}, {"io_uring_register", 427},
		{"acct", 163}, {"quotactl", 179}, {"nfsservctl", 180},
		{"vhangup", 153}, {"iopl", 172}, {"ioperm", 173},
	}
	numbers := make([]int, 0, len(table))
	names := make([]string, 0, len(table))
	for _, t := range table {
		numbers = append(numbers, t.nr)
		names = append(names, t.name)
	}
	return numbers, names
}

func setNoNewPrivs() error {
	if _, _, errno := syscall.Syscall6(sysPrctl, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	return nil
}

func noNewPrivsActive() (bool, error) {
	r, _, errno := syscall.Syscall6(sysPrctl, prGetNoNewPrivs, 0, 0, 0, 0, 0)
	if errno != 0 {
		return false, errno
	}
	return r == 1, nil
}

// SeccompMode reports the seccomp mode of the calling thread (0 disabled, 1 strict, 2 filter).
func SeccompMode() (int, error) {
	r, _, errno := syscall.Syscall6(sysPrctl, 21 /* PR_GET_SECCOMP */, 0, 0, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(r), nil
}

// SeccompAvailable reports whether the kernel supports seccomp filter mode without an error.
func SeccompAvailable() bool {
	_, err := SeccompMode()
	return err == nil
}

// ApplySeccompDenylistV1 installs the documented denylist filter. It requires no-new-privs to
// be set already (which EnforceFilesystem does). Denied syscalls return EPERM rather than
// terminating the process, so a workload observes a normal permission failure.
func ApplySeccompDenylistV1() (denied []string, err error) {
	nrs, names := deniedSyscallNumbers()

	// Layout:
	//   0        load arch
	//   1        jeq arch -> 3, else fall through to kill
	//   2        ret KILL_PROCESS (unknown architecture)
	//   3        load syscall nr
	//   4..3+n   jeq nr_i -> deny return, else fall through to the next test
	//   4+n      ret ALLOW  (the fall-through target for every non-matching test)
	//   5+n      ret ERRNO(EPERM)
	//
	// The order matters: a non-matching test must reach ALLOW. If the deny return sat directly
	// after the test block, a non-matching syscall would fall into it and every syscall would be
	// denied (which traps the Go runtime and breaks the workload entirely).
	prog := make([]syscall.SockFilter, 0, len(nrs)+5)
	prog = append(prog,
		syscall.SockFilter{Code: bpfLoadAbs, K: seccompDataArchOff},
		syscall.SockFilter{Code: bpfJumpEqual, Jt: 1, Jf: 0, K: auditArchX8664},
		syscall.SockFilter{Code: bpfReturn, K: seccompRetKillProc},
		syscall.SockFilter{Code: bpfLoadAbs, K: seccompDataNrOff},
	)
	denyIdx := 5 + len(nrs)
	for _, nr := range nrs {
		i := len(prog)
		jump := denyIdx - i - 1
		if jump < 0 || jump > 255 {
			return nil, fmt.Errorf("seccomp denylist jump offset out of bounds (%d, n=%d)", jump, len(nrs))
		}
		if nr < 0 || nr > 0x7fffffff {
			return nil, fmt.Errorf("seccomp syscall number out of bounds: %d", nr)
		}
		prog = append(prog, syscall.SockFilter{
			Code: bpfJumpEqual,
			Jt:   uint8(jump), // #nosec G115 -- bounds checked [0..255]
			Jf:   0,           // fall through to the next test / the trailing ALLOW
			K:    uint32(nr),  // #nosec G115 -- bounds checked [0..MaxInt32]
		})
	}
	prog = append(prog,
		syscall.SockFilter{Code: bpfReturn, K: seccompRetAllow},
		syscall.SockFilter{Code: bpfReturn, K: seccompRetErrno | uint32(syscall.EPERM)},
	)
	if len(prog) > 0xffff {
		return nil, fmt.Errorf("seccomp BPF filter length out of bounds (%d)", len(prog))
	}

	fprog := syscall.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]} // #nosec G115 -- bounds checked <= 0xffff
	if _, _, errno := syscall.Syscall6(sysPrctl, prSetSeccomp, seccompModeFilter,
		uintptr(unsafe.Pointer(&fprog)), 0, 0, 0); errno != 0 {
		return nil, fmt.Errorf("prctl(PR_SET_SECCOMP, FILTER): %w", errno)
	}
	return names, nil
}
