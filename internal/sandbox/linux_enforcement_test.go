//go:build linux && amd64

package sandbox

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests exercise the real kernel boundary. They are SKIPPED (not failed) when the host
// lacks the mandatory controls, but a plain `go test` on Linux without them cannot produce
// confinement evidence: see docs/verification/filesystem-enforcement-evidence.md for the
// environment that produced the recorded results.

func requireConfinement(t *testing.T) Capabilities {
	t.Helper()
	caps := DetectCapabilities()
	if !caps.Supported() {
		t.Skipf("CONFINED mode unsupported here: %s", strings.Join(caps.Missing, ", "))
	}
	return caps
}

// shellPath returns the shell path used to launch workloads (unresolved, so multi-call binaries
// keep their applet name in argv[0]) and its authorized resolved target.
func shellPath(t *testing.T) (requested, resolved string) {
	t.Helper()
	for _, candidate := range []string{"/bin/sh", "/usr/bin/sh", "/bin/busybox"} {
		if r, err := filepath.EvalSymlinks(candidate); err == nil {
			if info, serr := os.Stat(r); serr == nil && info.Mode().Perm()&0o111 != 0 {
				return candidate, r
			}
		}
	}
	t.Skip("no shell available for workload fixtures")
	return "", ""
}

type fixture struct {
	root    string
	out     string
	audit   string
	state   string
	profile Profile
	shell   string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	base := t.TempDir()
	// The confined workload runs as an unprivileged uid, so fixture directories must be
	// traversable and writable for it; the test process may be root, whose temp dirs are 0700.
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	if parent := filepath.Dir(base); parent != base {
		_ = os.Chmod(parent, 0o777)
	}
	root := filepath.Join(base, "ws")
	out := filepath.Join(root, "out")
	if err := os.MkdirAll(out, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, out} {
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "allowed.txt"), []byte("workspace-content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Synthetic sentinel outside every granted root. Never a real credential.
	if err := os.WriteFile(filepath.Join(base, "sentinel.txt"), []byte("SENTINEL\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	shell, shellResolved := shellPath(t)
	p := Profile{
		SchemaVersion:      ProfileSchemaVersion,
		Name:               "test-confined",
		Mode:               ModeConfined,
		WorkDir:            root,
		ReadRoots:          append([]string{root}, existingDirs("/bin", "/usr", "/lib", "/lib64", "/etc")...),
		WriteRoots:         []string{out},
		ReadFiles:          []string{"/dev/null", "/dev/urandom", "/dev/zero"},
		WriteFiles:         []string{"/dev/null"},
		ExecRoots:          []string{"/bin", "/usr/bin"},
		AllowedExecutables: []string{shellResolved},
		EnvAllowlist:       []string{"PATH", "LANG"},
		EnvFixed:           map[string]string{"PATH": "/bin:/usr/bin", "HOME": root},
		Network:            NetworkDisabled,
		TimeoutSeconds:     30,
		Limits:             Limits{MaxProcesses: 128, MaxOpenFiles: 256, MaxFileSizeMB: 8},
		RequiredControls:   MandatoryControls(),
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("fixture profile invalid: %v", err)
	}
	return fixture{
		root:    root,
		out:     out,
		audit:   filepath.Join(base, "audit", "audit.jsonl"),
		state:   filepath.Join(base, "state"),
		profile: p,
		shell:   shell,
	}
}

// existingDirs keeps fixture profiles usable on hosts where an optional runtime directory is
// absent: a Landlock rule for a missing path fails closed, which would obscure the real test.
func existingDirs(candidates ...string) []string {
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			out = append(out, c)
		}
	}
	return out
}

// TestSandboxHelperProcess is not an assertion: it is the confined workload used by the
// enforcement tests. It only acts when the supervisor-provided trigger variable is present.
func TestSandboxHelperProcess(t *testing.T) {
	action := os.Getenv("KERNVEIL_SANDBOX_HELPER")
	if action == "" {
		t.Skip("helper workload; launched by sandbox enforcement tests")
	}
	out := os.Getenv("KERNVEIL_HELPER_OUTPUT")
	result := "unknown"
	switch action {
	case "ptrace":
		_, _, errno := syscall.Syscall(syscall.SYS_PTRACE, 16 /* PTRACE_ATTACH */, 0, 0)
		result = "ptrace=" + errnoName(errno)
	case "socket":
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			result = "socket=" + err.Error()
			break
		}
		result = "socket=OK"
		_ = syscall.Close(fd)
	}
	if err := os.WriteFile(out, []byte(result+"\n"), 0o644); err != nil {
		t.Fatalf("helper cannot report its result: %v", err)
	}
}

func errnoName(errno syscall.Errno) string {
	if errno == 0 {
		return "OK"
	}
	return errno.Error()
}

// runGo launches the test binary itself as a real Go workload so syscall-level enforcement can be
// observed from inside the boundary rather than inferred from the supervisor.
func (f fixture) runGo(t *testing.T, action string) (Result, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot locate test binary: %v", err)
	}
	dir := filepath.Dir(exe)
	outPath := filepath.Join(f.out, "helper-"+action+".txt")
	p := f.profile
	p.AllowedExecutables = append(append([]string{}, p.AllowedExecutables...), exe)
	p.ExecRoots = append(append([]string{}, p.ExecRoots...), dir)
	p.ReadRoots = append(append([]string{}, p.ReadRoots...), dir)
	p.EnvAllowlist = append(append([]string{}, p.EnvAllowlist...), "KERNVEIL_SANDBOX_HELPER", "KERNVEIL_HELPER_OUTPUT")
	envFixed := make(map[string]string, len(f.profile.EnvFixed)+1)
	for k, v := range f.profile.EnvFixed {
		envFixed[k] = v
	}
	// When the test binary itself is compiled with -cover, testing.M needs a writable GOCOVERDIR;
	// keep it inside the already-writable test fixture subdir without changing production profiles.
	if testing.CoverMode() != "" {
		covDir := filepath.Join(f.out, "gocover-"+action)
		if mkErr := os.MkdirAll(covDir, 0o777); mkErr == nil {
			_ = os.Chmod(covDir, 0o777)
			envFixed["TMPDIR"] = covDir
			envFixed["GOCOVERDIR"] = covDir
		}
	}
	p.EnvFixed = envFixed
	if err := p.Validate(); err != nil {
		t.Fatalf("helper profile invalid: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := Launch(ctx, Request{
		Profile:    p,
		Executable: exe,
		Args:       []string{"-test.run=TestSandboxHelperProcess"},
		HostEnviron: []string{"PATH=/host/bin", "KERNVEIL_SANDBOX_HELPER=" + action,
			"KERNVEIL_HELPER_OUTPUT=" + outPath},
		AuditPath: f.audit,
		StateDir:  f.state,
	})
	data, _ := os.ReadFile(outPath)
	return res, strings.TrimSpace(string(data))
}

func (f fixture) run(t *testing.T, script string) Result {
	t.Helper()
	return f.runCtx(t, 10*time.Second, script)
}

func (f fixture) runCtx(t *testing.T, timeout time.Duration, script string) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return Launch(ctx, Request{
		Profile:       f.profile,
		Executable:    f.shell,
		Args:          []string{"-c", script},
		HostEnviron:   []string{"PATH=/host/bin", "LANG=C.UTF-8", "KERNVEIL_TEST_CANARY=canary-secret", "SSH_AUTH_SOCK=/tmp/agent.sock"},
		AuditPath:     f.audit,
		StateDir:      f.state,
		ProtectedDirs: []string{f.audit},
	})
}

// TestVerifyStatusFieldsRejectRetainedPrivileges covers the supervisor's own /proc reading. The
// workload's self-report is not trusted, so a mismatch must fail even when stage 2 claims success.
func TestVerifyStatusFieldsRejectRetainedPrivileges(t *testing.T) {
	good := map[string]string{"CapEff": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2"}
	if err := verifyStatusFields(good); err != nil {
		t.Fatalf("clean status rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{"capabilities retained", func(m map[string]string) { m["CapEff"] = "00000000a80425fb" }},
		{"no_new_privs missing", func(m map[string]string) { m["NoNewPrivs"] = "0" }},
		{"seccomp filter absent", func(m map[string]string) { m["Seccomp"] = "0" }},
		{"capabilities field absent", func(m map[string]string) { delete(m, "CapEff") }},
	}
	for _, tc := range cases {
		fields := map[string]string{"CapEff": good["CapEff"], "NoNewPrivs": good["NoNewPrivs"], "Seccomp": good["Seccomp"]}
		tc.mutate(fields)
		if err := verifyStatusFields(fields); err == nil {
			t.Errorf("%s: supervisor cross-check accepted a non-conforming workload", tc.name)
		}
	}
}

func TestDetectCapabilitiesUsesRealProbes(t *testing.T) {
	caps := DetectCapabilities()
	if caps.SchemaVersion != 1 {
		t.Fatalf("unexpected capability schema %d", caps.SchemaVersion)
	}
	if caps.KernelRelease == "" {
		t.Error("kernel release not measured")
	}
	if len(caps.Probes) == 0 {
		t.Fatal("no probes recorded; capability detection must be measured, not assumed")
	}
	for _, p := range caps.Probes {
		if p.Name == "" {
			t.Error("unnamed probe")
		}
	}
	if caps.ConfinedSupported != (len(caps.Missing) == 0) {
		t.Errorf("supported=%v inconsistent with missing=%v", caps.ConfinedSupported, caps.Missing)
	}
}

func TestLaunchEstablishesAttestedBoundary(t *testing.T) {
	caps := requireConfinement(t)
	f := newFixture(t)
	res := f.run(t, "echo confine-ok")

	if !res.Confined || !res.Started {
		t.Fatalf("expected a confined launch: state=%s reason=%s detail=%s", res.State, res.ReasonCode, res.Detail)
	}
	if res.ExitCode != 0 {
		t.Fatalf("workload failed: exit=%d state=%s detail=%s", res.ExitCode, res.State, res.Detail)
	}
	if res.Evidence == nil {
		t.Fatal("no boundary evidence recorded")
	}
	ev := res.Evidence
	if ev.LandlockABI < minLandlockABI {
		t.Errorf("landlock ABI %d below minimum", ev.LandlockABI)
	}
	if !ev.NoNewPrivs {
		t.Error("no_new_privs not reported")
	}
	if ev.SeccompMode != 2 {
		t.Errorf("seccomp mode %d, want 2", ev.SeccompMode)
	}
	if ev.CapEff != "0000000000000000" {
		t.Errorf("workload retained capabilities: %s", ev.CapEff)
	}
	if len(ev.SeccompDenied) == 0 {
		t.Error("no seccomp denylist recorded")
	}
	for _, ns := range []string{"pid", "net", "mnt", "ipc", "uts", "user"} {
		if ev.Namespaces[ns] == "" {
			t.Errorf("namespace %s not recorded in evidence", ns)
		}
	}
	if caps.LandlockABI != ev.LandlockABI {
		t.Errorf("probe ABI %d differs from session ABI %d", caps.LandlockABI, ev.LandlockABI)
	}
	if res.Leftover != 0 || !res.CleanupOK {
		t.Errorf("cleanup incomplete: leftovers=%d", res.Leftover)
	}
}

func TestFilesystemAllowedReadAndWrite(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	inFile := filepath.Join(f.root, "allowed.txt")
	outFile := filepath.Join(f.out, "w.txt")
	// Shell built-ins only: this asserts the Landlock grants, not the presence of host utilities.
	script := "read line < " + inFile + " || exit 9; echo \"$line\" > " + outFile + " || exit 8; read back < " + outFile + " || exit 7; [ \"$line\" = \"$back\" ] || exit 6"
	res := f.run(t, script)
	if res.ExitCode != 0 || !res.Confined {
		t.Fatalf("allowed operations failed: exit=%d state=%s detail=%s", res.ExitCode, res.State, res.Detail)
	}
	data, err := os.ReadFile(filepath.Join(f.out, "w.txt"))
	if err != nil {
		t.Fatalf("confined write did not reach the writable root: %v", err)
	}
	if strings.TrimSpace(string(data)) != "workspace-content" {
		t.Fatalf("unexpected confined write content %q", data)
	}
}

func TestFilesystemDeniesOutsideReadRoots(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	sentinel := filepath.Join(filepath.Dir(f.root), "sentinel.txt")
	res := f.run(t, "cat "+sentinel)
	if !res.Confined || !res.Started {
		t.Fatalf("workload was not confined/started: %s %s", res.State, res.Detail)
	}
	if res.ExitCode == 0 {
		t.Fatal("reading an unauthorized sentinel succeeded; filesystem boundary is not enforcing")
	}
	// The protected side effect must not have happened: content never reached the workload.
	// The workload's own output is inherited by the test, so assert via a marker file instead.
	marker := filepath.Join(f.root, "leak-marker")
	_ = os.Remove(marker)
	res = f.run(t, "cat "+sentinel+" > "+marker+" 2>/dev/null; echo done")
	if res.Confined != true {
		t.Fatalf("second run not confined: %s", res.Detail)
	}
	if _, err := os.Stat(marker); err == nil {
		data, _ := os.ReadFile(marker)
		if len(data) != 0 {
			t.Fatalf("sentinel content leaked into the workload: %q", data)
		}
	}
}

func TestFilesystemDeniesWriteOutsideWriteRoots(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	escape := filepath.Join(f.root, "escape.txt")
	res := f.run(t, "echo escaped > "+escape)
	if !res.Confined {
		t.Fatalf("launch failed before the write probe: %s", res.Detail)
	}
	if res.ExitCode == 0 {
		t.Fatal("write outside the writable root succeeded")
	}
	if _, err := os.Stat(escape); err == nil {
		t.Fatal("prohibited write produced a file on the host")
	}
}

func TestFilesystemDeniesHostPolicyAndState(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	// The audit journal is created by the supervisor and must never be readable or writable
	// from inside the boundary.
	res := f.run(t, "echo ok")
	if !res.Confined {
		t.Fatalf("launch failed: %s", res.Detail)
	}
	readProbe := filepath.Join(f.out, "audit-read-allowed")
	writeProbe := filepath.Join(f.out, "audit-write-allowed")
	// `read` and `echo` are shell built-ins, so a nonzero result cannot be blamed on a missing
	// host utility; the probe file is only created if the journal was actually reachable.
	res = f.run(t, "if read x < "+f.audit+"; then echo reached > "+readProbe+"; fi; if echo tamper >> "+f.audit+"; then echo reached > "+writeProbe+"; fi")
	if !res.Confined {
		t.Fatalf("probe launch failed: %s", res.Detail)
	}
	if _, err := os.Stat(readProbe); err == nil {
		t.Fatal("confined workload could read the audit journal")
	}
	if _, err := os.Stat(writeProbe); err == nil {
		t.Fatal("confined workload could write the audit journal")
	}
}

func TestNetworkNamespaceHasNoConnectivity(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	// A controlled local listener is the only target: no external network is contacted.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot create local listener: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if conn, aerr := ln.Accept(); aerr == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	res := f.run(t, "nc -w1 127.0.0.1 "+port+" </dev/null >/dev/null 2>&1; echo nc-exit:$?")
	if !res.Confined {
		t.Fatalf("launch failed: state=%s detail=%s", res.State, res.Detail)
	}
	// The namespace has no route to the host listener. The workload may lack nc entirely, in
	// which case the controller-side assertion below is what proves isolation.
	select {
	case <-accepted:
		t.Fatal("confined workload reached the host loopback listener; network namespace is not isolating")
	case <-time.After(300 * time.Millisecond):
	}
	if res.Evidence == nil {
		t.Fatal("no boundary evidence")
	}
	ours, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("read supervisor net namespace: %v", err)
	}
	if res.Evidence.Namespaces["net"] == ours {
		t.Fatal("workload shares the supervisor network namespace")
	}
	// /proc is not granted by the profile, so the workload cannot even enumerate interfaces.
	res = f.run(t, "cat /proc/net/dev >/dev/null")
	if res.ExitCode == 0 {
		t.Fatal("confined workload could read host network state through /proc")
	}
}

func TestEnvironmentAllowlistDropsAmbientSecrets(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	envFile := filepath.Join(f.out, "env.txt")
	res := f.run(t, "echo \"$KERNVEIL_TEST_CANARY\" > "+envFile+" && echo \"$SSH_AUTH_SOCK\" >> "+envFile+" && echo \"$PATH\" >> "+envFile)
	if !res.Confined || res.ExitCode != 0 {
		t.Fatalf("env dump failed: state=%s exit=%d detail=%s", res.State, res.ExitCode, res.Detail)
	}
	data, err := os.ReadFile(filepath.Join(f.out, "env.txt"))
	if err != nil {
		t.Fatalf("read env dump: %v", err)
	}
	got := string(data)
	if strings.Contains(got, "KERNVEIL_TEST_CANARY") || strings.Contains(got, "canary-secret") {
		t.Errorf("synthetic secret leaked into the confined environment:\n%s", got)
	}
	if strings.Contains(got, "SSH_AUTH_SOCK") {
		t.Errorf("SSH agent socket variable leaked into the confined environment:\n%s", got)
	}
	if strings.Contains(got, "/host/bin") {
		t.Errorf("host PATH overrode the pinned profile PATH:\n%s", got)
	}
	if !strings.Contains(got, "/bin:/usr/bin") {
		t.Errorf("pinned PATH missing from confined environment:\n%s", got)
	}
}

func TestProcessNamespaceHidesHostProcesses(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	// /proc is deliberately not granted: a host /proc bind reveals every host process to the
	// workload. Process isolation is therefore attested from the kernel view instead of probed
	// from inside, and the deliberate denial below is itself part of the boundary.
	res := f.run(t, "if read x < /proc/1/comm; then echo reached > "+filepath.Join(f.out, "proc-allowed")+"; fi")
	if !res.Confined {
		t.Fatalf("launch failed: state=%s detail=%s", res.State, res.Detail)
	}
	if _, err := os.Stat(filepath.Join(f.out, "proc-allowed")); err == nil {
		t.Fatal("confined workload could read host /proc; host process tree is exposed")
	}
	if res.Evidence == nil {
		t.Fatal("no boundary evidence")
	}
	for _, ns := range []string{"pid", "mnt", "net", "ipc", "uts", "user"} {
		ours, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil {
			t.Fatalf("read supervisor %s namespace: %v", ns, err)
		}
		if res.Evidence.Namespaces[ns] == ours {
			t.Errorf("workload shares the supervisor %s namespace", ns)
		}
	}
	if res.Leftover != 0 {
		t.Errorf("processes leaked after exit: %d", res.Leftover)
	}
}

func TestResourceLimitFileSizeEnforced(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	f.profile.Limits.MaxFileSizeMB = 1
	if err := f.profile.Validate(); err != nil {
		t.Fatal(err)
	}
	res := f.run(t, "dd if=/dev/zero of="+filepath.Join(f.out, "big.bin")+" bs=1048576 count=8 2>/dev/null; echo done")
	if !res.Confined {
		t.Fatalf("launch failed: %s", res.Detail)
	}
	info, err := os.Stat(filepath.Join(f.out, "big.bin"))
	if err != nil {
		t.Skipf("dd unavailable in fixture shell: %v", err)
	}
	if info.Size() > 1<<20 {
		t.Fatalf("RLIMIT_FSIZE not enforced: file is %d bytes", info.Size())
	}
}

func TestTimeoutTerminatesWorkloadAndCleansUp(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	start := time.Now()
	res := f.runCtx(t, 1500*time.Millisecond, "sleep 30")
	elapsed := time.Since(start)
	if !res.Confined || !res.Started {
		t.Fatalf("workload never started: %s %s", res.State, res.Detail)
	}
	if res.ReasonCode != ReasonTimedOut && res.ReasonCode != ReasonCanceled {
		t.Fatalf("expected timeout/cancel reason, got %s (state=%s exit=%d)", res.ReasonCode, res.State, res.ExitCode)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("timeout did not terminate promptly: %v", elapsed)
	}
	if res.Leftover != 0 {
		t.Fatalf("%d processes survived cleanup", res.Leftover)
	}
}

func TestUnauthorizedExecutableRefusedBeforeDispatch(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	ctx := context.Background()
	res := Launch(ctx, Request{
		Profile:       f.profile,
		Executable:    "/bin/unlisted-tool",
		Args:          []string{"x"},
		HostEnviron:   os.Environ(),
		AuditPath:     f.audit,
		StateDir:      f.state,
		ProtectedDirs: []string{f.audit},
	})
	if res.Confined || res.Started {
		t.Fatal("unauthorized executable was dispatched")
	}
	if res.ReasonCode != ReasonDeniedExecutable && res.ReasonCode != ReasonDeniedProfile {
		t.Fatalf("unexpected reason %s", res.ReasonCode)
	}
}

func TestWriteRootOverlappingAuditRejected(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	p := f.profile
	p.WriteRoots = append(p.WriteRoots, filepath.Dir(f.audit))
	res := Launch(context.Background(), Request{
		Profile: p, Executable: f.shell, Args: []string{"-c", "true"},
		AuditPath: f.audit, StateDir: f.state, ProtectedDirs: []string{f.audit},
	})
	if res.Confined || res.Started {
		t.Fatal("profile granting write access to audit state was accepted")
	}
	if res.ReasonCode != ReasonDeniedProtectedPath && res.ReasonCode != ReasonDeniedProfile {
		t.Fatalf("unexpected reason %s (%s)", res.ReasonCode, res.Detail)
	}
}

func TestMissingAuditJournalRefusesDispatch(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	res := Launch(context.Background(), Request{
		Profile: f.profile, Executable: f.shell, Args: []string{"-c", "echo should-not-run"},
		AuditPath: "", StateDir: f.state,
	})
	if res.Started || res.Confined {
		t.Fatal("workload dispatched without mandatory audit configuration")
	}
	if res.ReasonCode != ReasonDeniedAudit {
		t.Fatalf("expected audit denial, got %s", res.ReasonCode)
	}
}

func TestSessionRecordPersistedWithEvidence(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	res := f.run(t, "echo persisted")
	if !res.Confined {
		t.Fatalf("launch failed: %s", res.Detail)
	}
	rec, err := LoadSession(f.state, res.SessionID)
	if err != nil {
		t.Fatalf("session record missing: %v", err)
	}
	if rec.ProfileDigest != f.profile.Digest() {
		t.Errorf("session bound to %s, want %s", rec.ProfileDigest, f.profile.Digest())
	}
	if !rec.Confined || !rec.CleanupOK {
		t.Errorf("session record does not show confinement/cleanup: %+v", rec)
	}
	if len(rec.BoundaryEvidence) == 0 {
		t.Error("session record has no boundary evidence")
	}
}

func TestStopSessionRefusesUnownedRecord(t *testing.T) {
	f := newFixture(t)
	// A record with a fabricated pid/start time must never be signalled.
	rec := SessionRecord{
		SessionID: "kvs-00000000000000000000000000000001", State: StateRunning,
		ProfileName: "x", SupervisorPID: os.Getpid() + 100000, SupervisorStart: 12345,
		Executable: "/bin/sh",
	}
	if err := WriteSession(f.state, rec); err != nil {
		t.Fatalf("write session: %v", err)
	}
	if _, err := StopSession(f.state, rec.SessionID); err == nil {
		t.Fatal("stop accepted a session whose ownership could not be verified")
	}
}

func TestSeccompDeniesDocumentedSyscallInWorkload(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	// ptrace(2) is on the documented denylist: a confined Go workload must observe EPERM when it
	// actually calls it. Recording the denylist without attempting the syscall would be a claim,
	// not evidence.
	res, observed := f.runGo(t, "ptrace")
	if !res.Confined || res.ExitCode != 0 {
		t.Fatalf("helper workload failed: state=%s exit=%d detail=%s", res.State, res.ExitCode, res.Detail)
	}
	if observed != "ptrace=operation not permitted" {
		t.Fatalf("ptrace was not denied inside the boundary: %q", observed)
	}
	// The filter's own evidence is the authoritative record of what was installed.
	if res.Evidence == nil || len(res.Evidence.SeccompDenied) == 0 {
		t.Fatal("no seccomp denylist evidence")
	}
	found := false
	for _, name := range res.Evidence.SeccompDenied {
		if name == "ptrace" {
			found = true
		}
	}
	if !found {
		t.Errorf("ptrace missing from the installed denylist: %v", res.Evidence.SeccompDenied)
	}
}

func TestStartConfined_InteractiveStdioAndStderrBackpressure(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Write > 80 KB to stderr inside confined process to prove non-blocking concurrent draining
	// prevents OS pipe deadlock while streaming stdin/stdout cleanly.
	script := `dd if=/dev/zero bs=1024 count=80 2>/dev/null | tr '\0' 'E' >&2; read line; echo "ACK:$line"`
	proc, earlyRes, err := StartConfined(ctx, Request{
		Profile:     f.profile,
		Executable:  f.shell,
		Args:        []string{"-c", script},
		HostEnviron: os.Environ(),
		AuditPath:   f.audit,
		StateDir:    f.state,
	})
	if err != nil {
		t.Fatalf("StartConfined failed: %v (res=%+v)", err, earlyRes)
	}
	if !earlyRes.Confined || !earlyRes.Started || earlyRes.Evidence == nil || earlyRes.Evidence.SessionID != earlyRes.SessionID {
		t.Fatalf("expected attested session-bound Result before return: %+v", earlyRes)
	}

	if _, err := io.WriteString(proc.Stdin(), "hello-confined\n"); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	_ = proc.Stdin().Close()

	r := bufio.NewReader(proc.Stdout())
	line, err := r.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ACK:hello-confined" {
		t.Fatalf("unexpected stdout %q err=%v stderr=%s", line, err, proc.RecentStderr())
	}

	finalRes := proc.Result()
	if !finalRes.Confined || !finalRes.CleanupOK || finalRes.Leftover != 0 || finalRes.ExitCode != 0 {
		t.Fatalf("unexpected final confined result: %+v", finalRes)
	}
	if len(proc.RecentStderr()) == 0 {
		t.Fatal("expected bounded stderr capture under backpressure")
	}
}

func TestStartConfined_ContextCancelTerminatesPromptly(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	proc, _, err := StartConfined(ctx, Request{
		Profile:       f.profile,
		Executable:    f.shell,
		Args:          []string{"-c", "echo READY; sleep 30"},
		HostEnviron:   os.Environ(),
		AuditPath:     f.audit,
		StateDir:      f.state,
		ShutdownGrace: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartConfined failed: %v", err)
	}
	r := bufio.NewReader(proc.Stdout())
	line, _ := r.ReadString('\n')
	if strings.TrimSpace(line) != "READY" {
		t.Fatalf("expected READY, got %q", line)
	}
	cancel()
	res := proc.Result()
	if res.Leftover != 0 || !res.CleanupOK {
		t.Fatalf("expected zero leftovers after cancellation: %+v", res)
	}
	if res.ReasonCode != ReasonCanceled && res.ReasonCode != ReasonTimedOut {
		t.Fatalf("expected canceled/timeout reason code, got %+v", res)
	}
}

func TestStartConfined_ConcurrentWaitDoneAndRepeatedShutdown(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	ctx := context.Background()

	proc, _, err := StartConfined(ctx, Request{
		Profile:       f.profile,
		Executable:    f.shell,
		Args:          []string{"-c", "echo READY; sleep 0.05; exit 19"},
		HostEnviron:   os.Environ(),
		AuditPath:     f.audit,
		StateDir:      f.state,
		ShutdownGrace: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartConfined failed: %v", err)
	}
	const waiters = 8
	var wg sync.WaitGroup
	errs := make([]error, waiters)
	for i := 0; i < waiters; i++ {
		ch := proc.WaitDone()
		wg.Add(1)
		go func(idx int, c <-chan error) {
			defer wg.Done()
			errs[idx] = <-c
		}(i, ch)
	}
	wg.Wait()
	for i, werr := range errs {
		if werr == nil {
			t.Fatalf("waiter %d observed nil error for exit 19 confined child", i)
		}
	}
	// Post-exit WaitDone and repeated Shutdown must also preserve the non-zero exit error.
	if postErr := <-proc.WaitDone(); postErr == nil {
		t.Fatal("post-exit WaitDone returned nil error for exit 19 confined child")
	}
	sErr1 := proc.Shutdown()
	sErr2 := proc.Shutdown()
	if sErr1 == nil || sErr2 == nil || sErr1.Error() != sErr2.Error() {
		t.Fatalf("expected identical non-nil Shutdown errors, got %v vs %v", sErr1, sErr2)
	}
	res := proc.Result()
	if res.ExitCode != 19 || !res.CleanupOK || res.Leftover != 0 {
		t.Fatalf("unexpected confined result: %+v", res)
	}

	// Verify TrustRootDir in HostContext blocks overlap at launch.
	trustRootDir := filepath.Join(f.root, ".kernveil-trustroots")
	_ = os.MkdirAll(trustRootDir, 0o700)
	badProf := f.profile
	badProf.ReadRoots = append([]string{trustRootDir}, f.profile.ReadRoots...)
	deniedRes := Launch(ctx, Request{
		Profile:     badProf,
		Executable:  f.shell,
		Args:        []string{"-c", "true"},
		HostEnviron: os.Environ(),
		AuditPath:   f.audit,
		StateDir:    f.state,
		HostContext: &HostContext{TrustRootDir: trustRootDir},
	})
	if deniedRes.Started || deniedRes.Confined {
		t.Fatalf("expected TrustRootDir overlap to be denied before dispatch, got %+v", deniedRes)
	}
}

func TestAttestation_RejectsMismatchMissingAndCorruptEvidence(t *testing.T) {
	if _, err := decodeEvidence("{not-json"); err == nil {
		t.Fatal("expected corrupt evidence JSON rejection")
	}
	if _, err := decodeEvidence(`{"schema_version":1,"error":"setup failed"}`); err == nil || !strings.Contains(err.Error(), "setup failed") {
		t.Fatalf("expected explicit stage-2 failure extraction, got %v", err)
	}

	spec := launchSpec{
		SessionID:     "kvs-expected-session",
		ProfileDigest: "digest-expected",
		Executable:    "/bin/sh",
	}
	baseEv := BoundaryEvidence{
		SchemaVersion: 1,
		SessionID:     "kvs-expected-session",
		ProfileDigest: "digest-expected",
		Executable:    "/bin/sh",
		Uid:           confinedUID,
		LandlockABI:   minLandlockABI,
		NoNewPrivs:    true,
		SeccompMode:   seccompModeFilter,
		SeccompDenied: []string{"ptrace"},
		DeniedProbes:  []string{"/tmp/audit"},
		CapEff:        "0000000000000000",
	}

	if err := verifyBoundaryEvidence(baseEv, spec); err != nil {
		t.Fatalf("clean baseline evidence should pass verifyBoundaryEvidence: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*BoundaryEvidence)
		substr string
	}{
		{"wrong session id", func(e *BoundaryEvidence) { e.SessionID = "kvs-other" }, "session id mismatch"},
		{"wrong profile digest", func(e *BoundaryEvidence) { e.ProfileDigest = "digest-wrong" }, "profile digest mismatch"},
		{"wrong executable", func(e *BoundaryEvidence) { e.Executable = "/bin/bash" }, "executable mismatch"},
		{"wrong uid", func(e *BoundaryEvidence) { e.Uid = 0 }, "uid="},
		{"missing seccomp denylist", func(e *BoundaryEvidence) { e.SeccompDenied = nil }, "seccomp denylist"},
		{"missing denied probes", func(e *BoundaryEvidence) { e.DeniedProbes = nil }, "denied-access probes"},
		{"retained capabilities", func(e *BoundaryEvidence) { e.CapEff = "0000000000000001" }, "retains capabilities"},
		{"no_new_privs false", func(e *BoundaryEvidence) { e.NoNewPrivs = false }, "no_new_privs"},
	}
	for _, tc := range cases {
		ev := baseEv
		tc.mutate(&ev)
		err := verifyBoundaryEvidence(ev, spec)
		if err == nil || !strings.Contains(err.Error(), tc.substr) {
			t.Errorf("%s: expected verifyBoundaryEvidence rejection containing %q, got %v", tc.name, tc.substr, err)
		}
	}
}

func TestExecutableContract_SymlinkAndUnauthorizedCopy(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	// On busybox systems /bin/echo -> /bin/busybox; authorizing the resolved object lets /bin/echo
	// run cleanly with its argv[0], whereas copying a binary outside allowed_executables is blocked.
	if resolvedEcho, err := filepath.EvalSymlinks("/bin/echo"); err == nil && resolvedEcho == f.profile.AllowedExecutables[0] {
		res := Launch(context.Background(), Request{
			Profile:     f.profile,
			Executable:  "/bin/echo",
			Args:        []string{"symlink-ok"},
			HostEnviron: os.Environ(),
			AuditPath:   f.audit,
			StateDir:    f.state,
		})
		if !res.Confined || res.ExitCode != 0 {
			t.Fatalf("expected symlinked applet /bin/echo to run under resolved authorization: %+v", res)
		}
	}

	rogue := filepath.Join(f.root, "rogue-bin")
	_ = os.WriteFile(rogue, []byte("#!/bin/sh\necho rogue\n"), 0o755)
	rogueRes := Launch(context.Background(), Request{
		Profile:     f.profile,
		Executable:  rogue,
		HostEnviron: os.Environ(),
		AuditPath:   f.audit,
		StateDir:    f.state,
	})
	if rogueRes.Started || rogueRes.Confined || rogueRes.ReasonCode != ReasonDeniedExecutable {
		t.Fatalf("expected unlisted binary refusal before dispatch, got %+v", rogueRes)
	}
}

func TestManualProfile_HomeDirBlockedAtLaunch(t *testing.T) {
	requireConfinement(t)
	f := newFixture(t)
	manual := f.profile
	manual.ReadRoots = append([]string{}, f.profile.ReadRoots...)
	manual.ReadRoots = append(manual.ReadRoots, "/tmp")
	res := Launch(context.Background(), Request{
		Profile:     manual,
		Executable:  f.shell,
		Args:        []string{"-c", "echo nope"},
		HostEnviron: os.Environ(),
		AuditPath:   f.audit,
		StateDir:    f.state,
		HostContext: &HostContext{HomeDir: "/tmp"},
	})
	if res.Started || res.Confined || (res.ReasonCode != ReasonDeniedProfile && res.ReasonCode != ReasonDeniedProtectedPath) {
		t.Fatalf("expected HostContext home dir denial on manual profile, got %+v", res)
	}
}

func TestEndurance_ConfinedLaunches(t *testing.T) {
	rawN := os.Getenv("KERNVEIL_ENDURANCE_N")
	if rawN == "" {
		t.Skip("set KERNVEIL_ENDURANCE_N (e.g. 500 or 1000) to run bounded confined endurance test")
	}
	n, err := strconv.Atoi(rawN)
	if err != nil || n <= 0 {
		t.Fatalf("invalid KERNVEIL_ENDURANCE_N %q", rawN)
	}
	requireConfinement(t)
	f := newFixture(t)

	latencies := make([]time.Duration, 0, n)
	ctx := context.Background()
	for i := 0; i < n; i++ {
		t0 := time.Now()
		res := Launch(ctx, Request{
			Profile:     f.profile,
			Executable:  f.shell,
			Args:        []string{"-c", "true"},
			HostEnviron: os.Environ(),
			AuditPath:   f.audit,
			StateDir:    f.state,
		})
		dt := time.Since(t0)
		if !res.Confined || !res.Started || res.ExitCode != 0 || !res.CleanupOK || res.Leftover != 0 {
			t.Fatalf("iteration %d failed: %+v", i, res)
		}
		latencies = append(latencies, dt)
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	var sum time.Duration
	for _, d := range latencies {
		sum += d
	}
	p50 := latencies[len(latencies)*50/100]
	p95 := latencies[len(latencies)*95/100]
	p99 := latencies[len(latencies)*99/100]
	mean := sum / time.Duration(len(latencies))
	t.Logf("ENDURANCE n=%d mean=%s p50=%s p95=%s p99=%s max=%s",
		n, mean.Round(time.Millisecond), p50.Round(time.Millisecond), p95.Round(time.Millisecond), p99.Round(time.Millisecond), latencies[len(latencies)-1].Round(time.Millisecond))
}

func BenchmarkConfinedLaunch(b *testing.B) {
	caps := DetectCapabilities()
	if !caps.Supported() {
		b.Skip("CONFINED mode unsupported on this host")
	}
	base := b.TempDir()
	_ = os.Chmod(base, 0o777)
	if parent := filepath.Dir(base); parent != base {
		_ = os.Chmod(parent, 0o777)
	}
	ws := filepath.Join(base, "ws")
	out := filepath.Join(ws, "out")
	_ = os.MkdirAll(out, 0o777)
	_ = os.Chmod(ws, 0o777)
	_ = os.Chmod(out, 0o777)
	shResolved, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		b.Skip("/bin/sh unavailable")
	}
	prof := Profile{
		SchemaVersion:      ProfileSchemaVersion,
		Name:               "bench-confined",
		Mode:               ModeConfined,
		WorkDir:            ws,
		ReadRoots:          append([]string{ws}, existingDirs("/bin", "/usr", "/lib", "/lib64", "/etc")...),
		WriteRoots:         []string{out},
		ReadFiles:          []string{"/dev/null", "/dev/urandom", "/dev/zero"},
		WriteFiles:         []string{"/dev/null"},
		ExecRoots:          []string{"/bin", "/usr/bin"},
		AllowedExecutables: []string{shResolved},
		EnvAllowlist:       []string{"PATH"},
		EnvFixed:           map[string]string{"PATH": "/bin:/usr/bin", "HOME": ws},
		Network:            NetworkDisabled,
		TimeoutSeconds:     30,
		Limits:             Limits{MaxProcesses: 64, MaxOpenFiles: 256},
		RequiredControls:   MandatoryControls(),
	}
	auditPath := filepath.Join(base, "audit", "audit.jsonl")
	stateDir := filepath.Join(base, "state")
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := Launch(ctx, Request{
			Profile:     prof,
			Executable:  "/bin/sh",
			Args:        []string{"-c", "true"},
			HostEnviron: os.Environ(),
			AuditPath:   auditPath,
			StateDir:    stateDir,
		})
		if !res.Confined || res.ExitCode != 0 {
			b.Fatalf("bench launch failed: %+v", res)
		}
	}
}
