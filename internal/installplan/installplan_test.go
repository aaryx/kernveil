package installplan_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
)

var planNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func samplePlan(t testing.TB) installplan.Plan {
	t.Helper()
	id, err := pkgid.Parse("npm", "app@1.0.0", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	digest := artifact.Digest{Algorithm: "sha512", Hex: strings.Repeat("a", 128)}
	p := installplan.Plan{
		Ecosystem:          "npm",
		Operation:          installplan.OperationNPMCI,
		TargetDir:          filepath.Join(t.TempDir(), "project"),
		InstallInput:       "package-lock.json",
		InstallInputDigest: installplan.InputDigest([]byte(`{"lockfileVersion":3}`)),
		RootIdentity:       id,
		PolicyVersion:      "2026-12-01.v1",
		PolicyDigest:       strings.Repeat("b", 64),
		Graph: depgraph.Graph{
			Ecosystem: "npm",
			Format:    "npm-package-lock-v3",
			Roots:     []string{"npm/app@1.0.0"},
			Nodes: []depgraph.Node{{
				Ecosystem: "npm", Name: "app", Version: "1.0.0",
				Source: depgraph.SourceRegistry, Digests: map[string]string{"sha512": digest.Hex},
			}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
		},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem: "npm", Name: "app", Version: "1.0.0", Filename: "app-1.0.0.tgz",
			Digests: []artifact.Digest{digest}, VerifiedDigest: digest.String(), Status: installplan.VerificationVerified,
		}},
		Verification: installplan.Verification{
			MetadataVerified: true, ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true,
		},
	}
	p, err = installplan.New(p, planNow)
	if err != nil {
		t.Fatalf("new plan: %v", err)
	}
	return p
}

func TestPlanRoundTripAndIntegrity(t *testing.T) {
	p := samplePlan(t)
	if p.PlanID == "" || !strings.HasPrefix(p.PlanID, "kvp-") || len(p.PlanDigest) != 64 {
		t.Fatalf("plan identity missing: %+v", p)
	}
	if err := p.ValidateStrict(planNow.Add(time.Minute), p.PolicyDigest); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}

	path := filepath.Join(t.TempDir(), "plan.json")
	if err := installplan.WriteFile(path, p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("plan permissions too broad: %v", info.Mode().Perm())
		}
	}
	loaded, err := installplan.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Validate(planNow.Add(time.Minute), p.PolicyDigest); err != nil {
		t.Fatalf("loaded plan invalid: %v", err)
	}

	// Any artifact mutation breaks the digest.
	loaded.Artifacts[0].Filename = "replaced.tgz"
	if err := loaded.Validate(planNow, p.PolicyDigest); !errors.Is(err, installplan.ErrPlanModified) {
		t.Fatalf("expected ErrPlanModified, got %v", err)
	}
}

func TestPlanExpiryAndPolicyBinding(t *testing.T) {
	p := samplePlan(t)
	if err := p.Validate(planNow.Add(15*time.Minute), p.PolicyDigest); !errors.Is(err, installplan.ErrPlanExpired) {
		t.Fatalf("expected expiry rejection, got %v", err)
	}
	if err := p.Validate(planNow.Add(time.Minute), strings.Repeat("d", 64)); !errors.Is(err, installplan.ErrPlanPolicyMismatch) {
		t.Fatalf("expected policy mismatch, got %v", err)
	}
}

func TestPlanStrictRequiresVerifiedArtifacts(t *testing.T) {
	p := samplePlan(t)
	p.Artifacts[0].Status = installplan.VerificationUnverified
	p.Artifacts[0].VerifiedDigest = ""
	p, err := installplan.New(p, planNow)
	if err != nil {
		t.Fatalf("unverified plan should still be constructible for evidence: %v", err)
	}
	if err := p.ValidateStrict(planNow.Add(time.Minute), p.PolicyDigest); !errors.Is(err, installplan.ErrPlanIncomplete) {
		t.Fatalf("expected strict rejection, got %v", err)
	}
	p.Verification.ArtifactDigestVerified = false
	p2, err := installplan.New(p, planNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.ValidateStrict(planNow.Add(time.Minute), p2.PolicyDigest); err == nil {
		t.Fatal("expected strict rejection for unverified plan")
	}
}

func TestPlanValidationRejectsIncompleteInputs(t *testing.T) {
	cases := []func(*installplan.Plan){
		func(p *installplan.Plan) { p.TargetDir = "relative/dir" },
		func(p *installplan.Plan) { p.InstallInput = "../escape" },
		func(p *installplan.Plan) { p.InstallInput = "/abs/path" },
		func(p *installplan.Plan) { p.Operation = "npm_install_anything" },
		func(p *installplan.Plan) { p.Ecosystem = "pypi" },
		func(p *installplan.Plan) { p.Artifacts = nil },
		func(p *installplan.Plan) { p.Graph.Nodes = nil },
		func(p *installplan.Plan) { p.RootIdentity.ExactVersion = "" },
		func(p *installplan.Plan) { p.PolicyDigest = "short" },
		func(p *installplan.Plan) {
			p.Artifacts[0].Digests = nil
		},
		func(p *installplan.Plan) {
			p.Artifacts[0].Status = installplan.VerificationVerified
			p.Artifacts[0].VerifiedDigest = "sha512:" + strings.Repeat("f", 128)
		},
	}
	for i, mutate := range cases {
		p := samplePlan(t)
		mutate(&p)
		if _, err := installplan.New(p, planNow); err == nil {
			t.Fatalf("case %d: expected rejection", i)
		}
	}

	p := samplePlan(t)
	p.ExpiresAtUTC = planNow.Add(-time.Minute).Format(time.RFC3339Nano)
	if _, err := installplan.New(p, planNow); err == nil {
		t.Fatal("expiry before creation must be rejected")
	}
	p = samplePlan(t)
	p.ExpiresAtUTC = planNow.Add(48 * time.Hour).Format(time.RFC3339Nano)
	if _, err := installplan.New(p, planNow); err == nil {
		t.Fatal("lifetime over 24h must be rejected")
	}
}

func TestLoadFileStrictness(t *testing.T) {
	dir := t.TempDir()
	p := samplePlan(t)
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	withUnknown := strings.Replace(string(data), `"schema_version": 1,`, `"schema_version": 1, "extra": true,`, 1)
	path := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(path, []byte(withUnknown), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installplan.LoadFile(path); err == nil {
		t.Fatal("expected unknown field rejection")
	}
	dup := strings.Replace(string(data), `"schema_version": 1,`, `"schema_version": 1, "schema_version": 1,`, 1)
	path = filepath.Join(dir, "dup.json")
	if err := os.WriteFile(path, []byte(dup), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installplan.LoadFile(path); err == nil {
		t.Fatal("expected duplicate key rejection")
	}
	if _, err := installplan.LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected missing plan error")
	}
}

func FuzzDecodePlan(f *testing.F) {
	p := samplePlan(f)
	data, _ := p.Marshal()
	f.Add(data)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, err := installplan.Decode(data)
		if err != nil {
			return
		}
		if decoded.SchemaVersion != installplan.SchemaVersion {
			return
		}
		_ = decoded.VerifyIntegrity()
	})
}

func TestPlanDigestIsOrderIndependentForArtifacts(t *testing.T) {
	a := samplePlan(t)
	b := samplePlan(t)
	b.Artifacts = []installplan.ArtifactRecord{a.Artifacts[0], {
		Ecosystem: "npm", Name: "zzz", Version: "1.0.0", Filename: "zzz.tgz",
		Digests: []artifact.Digest{{Algorithm: "sha256", Hex: strings.Repeat("e", 64)}},
		Status:  installplan.VerificationVerified, VerifiedDigest: "sha256:" + strings.Repeat("e", 64),
	}}
	b.Graph.Nodes = append(b.Graph.Nodes, depgraph.Node{Ecosystem: "npm", Name: "zzz", Version: "1.0.0", Source: depgraph.SourceRegistry, Digests: map[string]string{"sha256": strings.Repeat("e", 64)}})
	b, err := installplan.New(b, planNow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := installplan.New(b, planNow)
	if err != nil {
		t.Fatal(err)
	}
	if c.PlanDigest != b.PlanDigest {
		t.Fatal("plan digest must be stable across construction")
	}
	if a.PlanDigest == b.PlanDigest {
		t.Fatal("different plans must not share a digest")
	}
}
