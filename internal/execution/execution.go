// Package execution provides controlled, non-shell subprocess supervision for upstream MCP servers.
// Note: Process supervision in GATEWAY mode does NOT provide OS-level kernel containment (CONFINED mode awaits Mission 03).
package execution

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const maxStderrBytes = 64 * 1024

var blockedEnvPrefixes = []string{
	"LD_PRELOAD=",
	"LD_LIBRARY_PATH=",
	"LD_AUDIT=",
	"LD_DEBUG=",
	"DYLD_",
	"PYTHONPATH=",
	"PYTHONHOME=",
	"PYTHONSTARTUP=",
	"PYTHONUSERBASE=",
	"PYTHONINSPECT=",
	"NODE_OPTIONS=",
	"NODE_PATH=",
	"NODE_EXTRA_CA_CERTS=",
	"PIP_CONFIG_FILE=",
	"PIP_INDEX_URL=",
	"PIP_EXTRA_INDEX_URL=",
	"PIP_FIND_LINKS=",
	"PIP_TRUSTED_HOST=",
	"NPM_CONFIG_",
	"BASH_ENV=",
	"ENV=",
	"ZDOTDIR=",
	"IFS=",
	"PROMPT_COMMAND=",
	"CDPATH=",
	"GCONV_PATH=",
	"HOSTALIASES=",
	"WSL_INTEROP=",
	"WSLENV=",
	"PERL5LIB=",
	"RUBYOPT=",
	"JAVA_TOOL_OPTIONS=",
}

// Spec describes an upstream subprocess to launch without shell interpretation.
type Spec struct {
	Command       string
	Args          []string
	WorkingDir    string
	AllowedEnv    []string
	HostEnviron   []string
	ShutdownGrace time.Duration
}

// ManagedProcess exposes controlled stdio streams and graceful termination for a spawned subprocess.
type ManagedProcess struct {
	cmd           *exec.Cmd
	stdin         io.WriteCloser
	stdout        io.ReadCloser
	stderrBuf     *ringBuffer
	exited        chan struct{}
	waitErr       error
	shutdownErr   error
	shutdownGrace time.Duration
	closeOnce     sync.Once
}

// BuildEnv constructs an allowlisted child environment while stripping dangerous loader variables.
func BuildEnv(allowlist, hostEnviron []string) []string {
	allowed := make(map[string]struct{}, len(allowlist))
	for _, k := range allowlist {
		norm := strings.TrimSpace(k)
		if norm != "" {
			allowed[strings.ToUpper(norm)] = struct{}{}
		}
	}
	var out []string
	for _, kv := range hostEnviron {
		if hasBlockedPrefix(kv) {
			continue
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(kv[:eq])
		if _, ok := allowed[key]; ok {
			out = append(out, kv)
		}
	}
	return out
}

func hasBlockedPrefix(kv string) bool {
	up := strings.ToUpper(kv)
	for _, p := range blockedEnvPrefixes {
		if strings.HasPrefix(up, p) {
			return true
		}
	}
	return false
}

// Start launches the configured executable directly (never via a shell) with controlled pipes and environment.
func Start(ctx context.Context, spec Spec) (*ManagedProcess, error) {
	if strings.TrimSpace(spec.Command) == "" {
		return nil, errors.New("upstream command is required")
	}
	if spec.ShutdownGrace <= 0 {
		spec.ShutdownGrace = 3 * time.Second
	}

	cmd := exec.Command(spec.Command, spec.Args...)
	if strings.TrimSpace(spec.WorkingDir) != "" {
		cmd.Dir = spec.WorkingDir
	}
	cmd.Env = BuildEnv(spec.AllowedEnv, spec.HostEnviron)
	configureCmd(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create upstream stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("create upstream stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("create upstream stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, fmt.Errorf("start upstream server %q: %w", spec.Command, err)
	}

	rb := newRingBuffer(maxStderrBytes)
	exited := make(chan struct{})

	proc := &ManagedProcess{
		cmd:           cmd,
		stdin:         stdin,
		stdout:        stdout,
		stderrBuf:     rb,
		exited:        exited,
		shutdownGrace: spec.ShutdownGrace,
	}

	var stderrWG sync.WaitGroup
	stderrWG.Add(1)
	go func() {
		defer stderrWG.Done()
		_, _ = io.Copy(rb, stderr)
	}()

	go func() {
		// Wait for stderr drain before cmd.Wait completes.
		stderrWG.Wait()
		err := cmd.Wait()
		proc.waitErr = err
		close(exited)
	}()

	// Ensure context cancellation triggers orderly single-execution shutdown.
	go func() {
		select {
		case <-ctx.Done():
			_ = proc.Shutdown()
		case <-exited:
		}
	}()

	return proc, nil
}

// Stdin returns the upstream process stdin writer.
func (p *ManagedProcess) Stdin() io.WriteCloser { return p.stdin }

// Stdout returns the upstream process stdout reader.
func (p *ManagedProcess) Stdout() io.ReadCloser { return p.stdout }

// WaitDone yields the process exit error when the subprocess terminates and is reaped.
// Every concurrent caller receives an independent buffered channel carrying the terminal waitErr.
func (p *ManagedProcess) WaitDone() <-chan error {
	ch := make(chan error, 1)
	if p == nil {
		close(ch)
		return ch
	}
	select {
	case <-p.exited:
		ch <- p.waitErr
		close(ch)
	default:
		go func() {
			<-p.exited
			ch <- p.waitErr
			close(ch)
		}()
	}
	return ch
}

// RecentStderr returns the bounded tail of upstream stderr diagnostics.
func (p *ManagedProcess) RecentStderr() string {
	if p == nil || p.stderrBuf == nil {
		return ""
	}
	return p.stderrBuf.String()
}

// Shutdown gracefully closes stdin, waits up to ShutdownGrace, and forcefully terminates if needed.
// Concurrent and repeated callers all observe the same terminal shutdownErr.
func (p *ManagedProcess) Shutdown() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		p.shutdownErr = p.shutdownInternal()
	})
	return p.shutdownErr
}

func (p *ManagedProcess) shutdownInternal() error {
	if p.stdin != nil {
		_ = p.stdin.Close()
	}
	timer := time.NewTimer(p.shutdownGrace)
	defer timer.Stop()

	select {
	case <-p.exited:
		return p.waitErr
	case <-timer.C:
		_ = killProcessTree(p.cmd)
		select {
		case <-p.exited:
			return p.waitErr
		case <-time.After(2 * time.Second):
			return errors.New("timed out waiting for upstream subprocess to reap after kill")
		}
	}
}

type ringBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newRingBuffer(max int) *ringBuffer {
	return &ringBuffer{max: max}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(p) >= r.max {
		r.buf = append(r.buf[:0], p[len(p)-r.max:]...)
		return len(p), nil
	}
	total := len(r.buf) + len(p)
	if total > r.max {
		drop := total - r.max
		copy(r.buf, r.buf[drop:])
		r.buf = r.buf[:len(r.buf)-drop]
	}
	r.buf = append(r.buf, p...)
	return len(p), nil
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(bytes.Clone(r.buf))
}
