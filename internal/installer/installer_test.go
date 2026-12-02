package installer_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/supplypolicy"
)

type fakeExecutor struct {
	calls int
	spec  installer.Spec
	res   installer.Result
	err   error
}

func (f *fakeExecutor) Run(_ context.Context, spec installer.Spec) (installer.Result, error) {
	f.calls++
	f.spec = spec
	return f.res, f.err
}

type fixture struct {
	plan   installplan.Plan
	store  *artifact.Store
	engine *supplypolicy.Engine
	dir    string
}

func newFixture(t *testing.T, now time.Time) fixture {
	t.Helper()
	dir := t.TempDir()
	store, err := artifact.Open(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("tarball bytes for fixture")
	digest := artifact.Digest{Algorithm: "sha256", Hex: sha256Hex(payload)}
	res, addr, err := store.Put(strings.NewReader(string(payload)), artifact.Expected{Digests: []artifact.Digest{digest}})
	if err != nil {
		t.Fatalf("store fixture artifact: %v", err)
	}
	if res.Size != int64(len(payload)) {
		t.Fatalf("unexpected stored size %d", res.Size)
	}
	lockBytes := []byte(`{"lockfileVersion":3}`)
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), lockBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := pkgid.Parse("npm", "app@1.0.0", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := supplypolicy.New(supplypolicy.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	p := installplan.Plan{
		Ecosystem: "npm", Operation: installplan.OperationNPMCI,
		TargetDir: dir, InstallInput: "package-lock.json", InstallInputDigest: installplan.InputDigest(lockBytes),
		RootIdentity: root, PolicyVersion: engine.PolicyVersion(), PolicyDigest: engine.PolicyDigest(),
		Graph: depgraph.Graph{
			Ecosystem: "npm",
			Roots:     []string{"npm/app@1.0.0"},
			Nodes: []depgraph.Node{{
				Ecosystem: "npm", Name: "app", Version: "1.0.0",
				Source: depgraph.SourceRegistry, Digests: map[string]string{"sha256": digest.Hex},
			}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
		},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem: "npm", Name: "app", Version: "1.0.0", Filename: "app-1.0.0.tgz",
			Digests: []artifact.Digest{digest}, VerifiedDigest: addr.String(), Status: installplan.VerificationVerified,
		}},
		Verification: installplan.Verification{
			MetadataVerified: true, ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true,
		},
	}
	plan, err := installplan.New(p, now)
	if err != nil {
		t.Fatalf("new plan: %v", err)
	}
	return fixture{plan: plan, store: store, engine: engine, dir: dir}
}

func (f fixture) mediator(t *testing.T, exec installer.Executor) (*installer.Mediator, *audit.Journal, string) {
	t.Helper()
	journalPath := filepath.Join(t.TempDir(), "audit.jsonl")
	journal, err := audit.OpenJournal(journalPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return &installer.Mediator{
		Plan:        f.plan,
		Engine:      f.engine,
		Journal:     journal,
		Executor:    exec,
		Store:       f.store,
		SessionID:   "installer-test",
		Mode:        "GATEWAY",
		Commands:    map[string]string{"npm": "npm", "pypi": "pip"},
		HostEnviron: []string{"PATH=/usr/bin"},
		AllowedEnv:  []string{"PATH"},
		Timeout:     5 * time.Second,
		Now:         func() time.Time { return time.Date(2026, 12, 1, 12, 1, 0, 0, time.UTC) },
	}, journal, journalPath
}

var fixtureNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func TestMediatorDeniesWithoutConfirmationAndDoesNotDispatch(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{}
	m, _, _ := f.mediator(t, exec)
	out, err := m.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: false})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Authorized || out.Dispatched || out.ReasonCode != installer.CodeDeniedConfirmation {
		t.Fatalf("expected confirmation denial, got %+v", out)
	}
	if exec.calls != 0 {
		t.Fatal("denied installation must not invoke the installer")
	}

	out, _ = m.Apply(t.Context(), installer.Request{PlanDigest: "wrong", Confirm: true})
	if out.ReasonCode != installer.CodeDeniedConfirmation || exec.calls != 0 {
		t.Fatalf("wrong plan digest must deny without dispatch: %+v", out)
	}
}

func TestMediatorSuccessAuditsBeforeDispatch(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{res: installer.Result{ExitCode: 0, StdoutTail: "added 1 package"}}
	m, _, journalPath := f.mediator(t, exec)
	out, err := m.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !out.Authorized || !out.Dispatched || !out.Installed || out.ReasonCode != installer.CodeSucceeded {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if exec.calls != 1 {
		t.Fatalf("expected one dispatch, got %d", exec.calls)
	}
	if exec.spec.Command != "npm" || exec.spec.Args[0] != "ci" {
		t.Fatalf("unexpected installer spec: %+v", exec.spec)
	}
	if !containsArg(exec.spec.Args, "--ignore-scripts") {
		t.Fatalf("scripts must be disabled by default: %v", exec.spec.Args)
	}
	vr, err := audit.VerifyFile(journalPath)
	if err != nil || !vr.Valid || vr.RecordCount != 3 {
		t.Fatalf("expected 3 chained audit records, got %+v err=%v", vr, err)
	}
}

func TestMediatorRejectsTamperedExpiredAndPolicyMismatchedPlans(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{}
	m, _, _ := f.mediator(t, exec)

	expired := m.Plan
	expired.CreatedAtUTC = fixtureNow.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	expired.ExpiresAtUTC = fixtureNow.Add(-time.Minute).Format(time.RFC3339Nano)
	expired.PlanDigest = ""
	expired.PlanID = ""
	expired, err := installplan.New(expired, fixtureNow.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	m.Plan = expired
	out, _ := m.Apply(t.Context(), installer.Request{PlanDigest: expired.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeDeniedPlan || exec.calls != 0 {
		t.Fatalf("expired plan must deny: %+v", out)
	}

	m.Plan = f.plan
	m.Engine, _ = supplypolicy.New(func() supplypolicy.Policy {
		p := supplypolicy.DefaultPolicy()
		p.PolicyVersion = "other"
		return p
	}())
	out, _ = m.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeDeniedPlan || exec.calls != 0 {
		t.Fatalf("policy mismatch must deny: %+v", out)
	}

	tampered := f.plan
	tampered.Artifacts[0].VerifiedDigest = "sha256:" + strings.Repeat("0", 64)
	tampered.PlanDigest = f.plan.PlanDigest // retain the old digest
	m.Plan = tampered
	m.Engine = f.engine
	out, err = m.Apply(t.Context(), installer.Request{PlanDigest: tampered.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeDeniedPlan {
		t.Fatalf("modified plan must deny: %+v (err=%v)", out, err)
	}
	if exec.calls != 0 {
		t.Fatal("plan denial must not dispatch")
	}
}

func TestMediatorRequiresAuditAndVerifiedArtifacts(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{}
	m, _, _ := f.mediator(t, exec)
	m.Journal = nil
	out, _ := m.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeDeniedAudit || exec.calls != 0 {
		t.Fatalf("missing audit must deny: %+v", out)
	}

	f2 := newFixture(t, fixtureNow)
	m2, _, _ := f2.mediator(t, exec)
	m2.Store = nil
	out, _ = m2.Apply(t.Context(), installer.Request{PlanDigest: f2.plan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeDeniedArtifact || exec.calls != 0 {
		t.Fatalf("missing store must deny: %+v", out)
	}

	// Removing the stored bytes after planning is detected before dispatch.
	f3 := newFixture(t, fixtureNow)
	m3, _, _ := f3.mediator(t, exec)
	addr, err := artifact.ParseDigest(f3.plan.Artifacts[0].VerifiedDigest)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := f3.store.Path(addr)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	out, _ = m3.Apply(t.Context(), installer.Request{PlanDigest: f3.plan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeDeniedArtifact || exec.calls != 0 {
		t.Fatalf("missing verified artifact must deny: %+v", out)
	}
}

func TestMediatorRejectsChangedInstallInput(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{}
	m, _, _ := f.mediator(t, exec)
	// The lockfile is substituted between planning and dispatch.
	if err := os.WriteFile(filepath.Join(f.dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := m.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.ReasonCode != installer.CodeInputChanged {
		t.Fatalf("expected input-change denial, got %+v", out)
	}
	if exec.calls != 0 {
		t.Fatal("changed input must not dispatch the installer")
	}
}

func TestMediatorDenialMatrixNeverDispatches(t *testing.T) {
	otherPolicy := supplypolicy.DefaultPolicy()
	otherPolicy.PolicyVersion = "other-policy"
	otherEngine, err := supplypolicy.New(otherPolicy)
	if err != nil {
		t.Fatal(err)
	}
	emptyStore, err := artifact.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*installer.Mediator, *installer.Request)
		code   string
	}{
		{"no-policy", func(m *installer.Mediator, _ *installer.Request) { m.Engine = nil }, installer.CodeDeniedPolicy},
		{"policy-mismatch", func(m *installer.Mediator, _ *installer.Request) { m.Engine = otherEngine }, installer.CodeDeniedPlan},
		{"wrong-plan-digest", func(_ *installer.Mediator, r *installer.Request) { r.PlanDigest = "kvp-deadbeef" }, installer.CodeDeniedConfirmation},
		{"no-store", func(m *installer.Mediator, _ *installer.Request) { m.Store = nil }, installer.CodeDeniedArtifact},
		{"artifact-missing", func(m *installer.Mediator, _ *installer.Request) { m.Store = emptyStore }, installer.CodeDeniedArtifact},
		{"no-installer", func(m *installer.Mediator, _ *installer.Request) { m.Commands = map[string]string{} }, installer.CodeDeniedInstaller},
		{"no-audit", func(m *installer.Mediator, _ *installer.Request) { m.Journal = nil }, installer.CodeDeniedAudit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, fixtureNow)
			exec := &fakeExecutor{}
			m, _, _ := f.mediator(t, exec)
			req := installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true}
			tc.mutate(m, &req)
			out, err := m.Apply(t.Context(), req)
			if err != nil {
				t.Fatalf("denial must not return a transport error: %v", err)
			}
			if out.ReasonCode != tc.code {
				t.Fatalf("expected %s, got %+v", tc.code, out)
			}
			if out.Authorized || out.Dispatched {
				t.Fatalf("denied operation must not be authorized/dispatched: %+v", out)
			}
			if exec.calls != 0 {
				t.Fatalf("denied operation invoked the installer %d time(s)", exec.calls)
			}
		})
	}
}

func TestMediatorFailureTimeoutCancelAndPostVerify(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{res: installer.Result{ExitCode: 1, StderrTail: "boom"}}
	m, _, _ := f.mediator(t, exec)
	out, err := m.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Installed || out.ReasonCode != installer.CodeFailed || out.ExitCode != 1 {
		t.Fatalf("expected failure outcome, got %+v", out)
	}

	exec = &fakeExecutor{res: installer.Result{TimedOut: true}, err: context.DeadlineExceeded}
	m2, _, _ := f.mediator(t, exec)
	out, _ = m2.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeTimedOut {
		t.Fatalf("expected timeout, got %+v", out)
	}

	exec = &fakeExecutor{res: installer.Result{Canceled: true}, err: context.Canceled}
	m3, _, _ := f.mediator(t, exec)
	out, _ = m3.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeCanceled {
		t.Fatalf("expected cancellation, got %+v", out)
	}

	exec = &fakeExecutor{res: installer.Result{ExitCode: 0}}
	m4, _, _ := f.mediator(t, exec)
	m4.PostVerify = func(context.Context, installer.Outcome) error { return errors.New("installed tree mismatch") }
	out, err = m4.Apply(t.Context(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !out.Installed || out.Verified || out.ReasonCode != installer.CodePostVerifyFailed {
		t.Fatalf("post-verify failure must not claim verified success: %+v", out)
	}
}

func TestMediatorPipArgumentsAndScriptPolicy(t *testing.T) {
	f := newFixture(t, fixtureNow)
	exec := &fakeExecutor{res: installer.Result{ExitCode: 0}}
	m, _, _ := f.mediator(t, exec)
	allow := supplypolicy.DefaultPolicy()
	allow.AllowInstallScripts = true
	engine, _ := supplypolicy.New(allow)
	// Rebuild the plan so its policy digest matches the permissive policy.
	p := f.plan
	p.PolicyDigest = engine.PolicyDigest()
	p.PolicyVersion = engine.PolicyVersion()
	p, err := installplan.New(p, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	m.Engine = engine
	m.Plan = p
	if _, err := m.Apply(t.Context(), installer.Request{PlanDigest: p.PlanDigest, Confirm: true}); err != nil {
		t.Fatal(err)
	}
	if containsArg(exec.spec.Args, "--ignore-scripts") {
		t.Fatalf("scripts explicitly allowed must not be disabled: %v", exec.spec.Args)
	}

	// pip mediation builds hash-checking, no-dependency, wheel-only arguments.
	requirementsBytes := []byte("app==1.0.0 --hash=sha256:" + strings.Repeat("a", 64) + "\n")
	pipPlan := installplan.Plan{
		Ecosystem: "pypi", Operation: installplan.OperationPipInstallHashes,
		TargetDir: f.dir, InstallInput: "requirements.lock", InstallInputDigest: installplan.InputDigest(requirementsBytes),
		RootIdentity: pkgid.Identity{Ecosystem: "pypi", CanonicalName: "app", ExactVersion: "1.0.0",
			ConstraintKind: pkgid.ConstraintExact, SourceKind: pkgid.SourceRegistry, RegistryID: "pypi"},
		PolicyVersion: engine.PolicyVersion(), PolicyDigest: engine.PolicyDigest(),
		Graph: depgraph.Graph{Ecosystem: "pypi", Nodes: []depgraph.Node{{Ecosystem: "pypi", Name: "app", Version: "1.0.0", Source: depgraph.SourceRegistry}},
			Completeness: depgraph.Completeness{PinnedSet: true, Reason: "REQUIREMENTS_FILE_HAS_NO_EDGE_INFORMATION"}},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem: "pypi", Name: "app", Version: "1.0.0", Filename: "app-1.0.0-py3-none-any.whl",
			Digests:        []artifact.Digest{f.plan.Artifacts[0].Digests[0]},
			Status:         installplan.VerificationVerified,
			VerifiedDigest: f.plan.Artifacts[0].VerifiedDigest,
		}},
		Verification: installplan.Verification{ArtifactDigestVerified: true, PinnedSetComplete: true},
	}
	pipPlan, err = installplan.New(pipPlan, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	m.Plan = pipPlan
	if err := os.WriteFile(filepath.Join(f.dir, "requirements.lock"), requirementsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := m.Apply(t.Context(), installer.Request{PlanDigest: pipPlan.PlanDigest, Confirm: true})
	if out.ReasonCode != installer.CodeSucceeded {
		t.Fatalf("expected mediated pip success, got %+v", out)
	}
	for _, want := range []string{"--require-hashes", "--no-deps", "--only-binary=:all:"} {
		if !containsArg(exec.spec.Args, want) {
			t.Fatalf("pip mediation missing %s: %v", want, exec.spec.Args)
		}
	}
}

func TestSupportedCommandMatrix(t *testing.T) {
	if !installer.SupportedCommandFor("npm", installplan.OperationNPMCI) {
		t.Fatal("npm ci should be supported")
	}
	if !installer.SupportedCommandFor("pypi", installplan.OperationPipInstallHashes) {
		t.Fatal("pip hashes should be supported")
	}
	if installer.SupportedCommandFor("npm", installplan.OperationPipInstallHashes) {
		t.Fatal("cross-ecosystem operation must be unsupported")
	}
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
