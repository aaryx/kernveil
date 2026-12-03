package supplypolicy_test

import (
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/supplypolicy"
	"github.com/kernveil/kernveil/internal/typosquat"
)

func TestPolicyTyposquatting_MonotonicSignalNeverRelaxesHardDeny(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pol := supplypolicy.DefaultPolicy()
	pol.DenyHighTyposquat = true
	pol.MinPackageAgeDays = 0
	pol.RequireArtifactDigest = false
	eng, err := supplypolicy.New(pol)
	if err != nil {
		t.Fatal(err)
	}

	// 1. High-risk typosquat name ("reqeusts") is rejected when DenyHighTyposquat=true.
	cand := supplypolicy.Candidate{
		Identity: pkgid.Identity{
			Ecosystem: "pypi", CanonicalName: "reqeusts", ExactVersion: "1.0.0",
			ConstraintKind: pkgid.ConstraintExact, SourceKind: pkgid.SourceRegistry,
			RegistryID: "pypi", RegistryURL: "https://pypi.org",
		},
		MetadataPresent:   true,
		MetadataFetchedAt: now,
		PackageOnly:       true,
	}
	dec := eng.Evaluate(cand, now)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeSuspectedTyposquat {
		t.Fatalf("expected TYPOSQUAT_RISK_HIGH denial, got %+v", dec)
	}
	if dec.Typosquat == nil || dec.Typosquat.RiskLevel != typosquat.RiskHigh {
		t.Fatalf("expected attached high-risk typosquat report, got %+v", dec.Typosquat)
	}

	// 2. Known safe name ("requests") still fails hard policy DENY if denylisted or missing required artifact digest.
	pol2 := supplypolicy.DefaultPolicy()
	pol2.PackageDenylist = []string{"pypi:requests"}
	eng2, err := supplypolicy.New(pol2)
	if err != nil {
		t.Fatal(err)
	}
	candSafe := cand
	candSafe.Identity.CanonicalName = "requests"
	dec2 := eng2.Evaluate(candSafe, now)
	if dec2.Allowed || dec2.PrimaryReason == "" {
		t.Fatalf("zero typosquat risk must NEVER override hard DENY, got %+v", dec2)
	}
	if dec2.Typosquat == nil || dec2.Typosquat.RiskLevel != typosquat.RiskNone {
		t.Fatalf("expected NONE typosquat risk on exact match requests, got %+v", dec2.Typosquat)
	}
}
