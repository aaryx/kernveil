package supplychain_test

import (
	"context"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/registry"
	"github.com/kernveil/kernveil/internal/supplychain"
)

// fakeClient is a deterministic registry.Client fixture.
type fakeClient struct {
	eco  string
	meta registry.PackageMetadata
	err  error
}

func (f *fakeClient) Ecosystem() string { return f.eco }

func (f *fakeClient) FetchMetadata(ctx context.Context, name, version string) (registry.PackageMetadata, error) {
	if f.err != nil {
		return registry.PackageMetadata{}, f.err
	}
	m := f.meta
	return m, nil
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestPackageAgeVersusVersionAge(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	mk := func(pkgAge, verAge *time.Time) registry.PackageMetadata {
		m := registry.PackageMetadata{
			Ecosystem: registry.EcosystemNPM, CanonicalName: "pkg", RequestedName: "pkg",
			ResolvedVer: "2.0.0", Exists: true, VersionExists: true,
		}
		m.PackageCreatedAtUTC = pkgAge
		m.VersionPublishedAtUTC = verAge
		if verAge != nil {
			m.PublishedAtUTC = verAge
		} else if pkgAge != nil {
			m.PublishedAtUTC = pkgAge
		}
		return m
	}

	cases := []struct {
		name       string
		pkgAge     *time.Time
		verAge     *time.Time
		minPkg     int
		minVer     int
		wantAllow  bool
		wantStatus string
		wantBasis  string
	}{
		{
			name:   "established package with recent version denied by version age",
			pkgAge: ptrTime(now.AddDate(-2, 0, 0)), verAge: ptrTime(now.AddDate(0, 0, -3)),
			minPkg: 90, minVer: 30, wantAllow: false, wantStatus: supplychain.StatusVersionTooRecent,
		},
		{
			name:   "established package with recent version allowed when version age disabled",
			pkgAge: ptrTime(now.AddDate(-2, 0, 0)), verAge: ptrTime(now.AddDate(0, 0, -3)),
			minPkg: 90, minVer: 0, wantAllow: true, wantStatus: supplychain.StatusPolicySatisfied,
			wantBasis: supplychain.AgeBasisPackageCreation,
		},
		{
			name:   "recently created package denied by package age",
			pkgAge: ptrTime(now.AddDate(0, 0, -10)), verAge: ptrTime(now.AddDate(0, 0, -10)),
			minPkg: 90, minVer: 0, wantAllow: false, wantStatus: supplychain.StatusPackageTooRecent,
		},
		{
			name:   "missing creation timestamp falls back conservatively to version time",
			pkgAge: nil, verAge: ptrTime(now.AddDate(-1, 0, 0)),
			minPkg: 90, minVer: 0, wantAllow: true, wantStatus: supplychain.StatusPolicySatisfied,
			wantBasis: supplychain.AgeBasisVersionFallback,
		},
		{
			name:   "no timestamps at all fails closed",
			pkgAge: nil, verAge: nil,
			minPkg: 90, minVer: 0, wantAllow: false, wantStatus: supplychain.StatusMetadataIncomplete,
		},
		{
			name:   "missing version timestamp fails closed when version age required",
			pkgAge: ptrTime(now.AddDate(-2, 0, 0)), verAge: nil,
			minPkg: 90, minVer: 30, wantAllow: false, wantStatus: supplychain.StatusMetadataIncomplete,
		},
		{
			name:   "future timestamp is treated as zero age",
			pkgAge: ptrTime(now.AddDate(1, 0, 0)), verAge: ptrTime(now.AddDate(1, 0, 0)),
			minPkg: 90, minVer: 0, wantAllow: false, wantStatus: supplychain.StatusPackageTooRecent,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &fakeClient{eco: registry.EcosystemNPM, meta: mk(tc.pkgAge, tc.verAge)}
			checker := supplychain.NewChecker(config.SupplyChainConfig{
				MinPackageAgeDays: tc.minPkg,
				MinVersionAgeDays: tc.minVer,
			}, func() time.Time { return now }, client)
			res := checker.Evaluate(context.Background(), "npm", "pkg", "2.0.0")
			if res.Allowed != tc.wantAllow || res.Status != tc.wantStatus {
				t.Fatalf("got allowed=%v status=%s expl=%s, want %v %s", res.Allowed, res.Status, res.Explanation, tc.wantAllow, tc.wantStatus)
			}
			if tc.wantBasis != "" && res.AgeBasis != tc.wantBasis {
				t.Fatalf("age basis = %q, want %q", res.AgeBasis, tc.wantBasis)
			}
		})
	}
}

func TestVersionAgeReportsDistinctFields(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	meta := registry.PackageMetadata{
		Ecosystem: registry.EcosystemPyPI, CanonicalName: "pkg", RequestedName: "pkg",
		ResolvedVer: "1.0.0", Exists: true, VersionExists: true,
		PackageCreatedAtUTC:   ptrTime(now.AddDate(-3, 0, 0)),
		VersionPublishedAtUTC: ptrTime(now.AddDate(0, 0, -120)),
	}
	checker := supplychain.NewChecker(config.SupplyChainConfig{
		MinPackageAgeDays: 90, MinVersionAgeDays: 30,
	}, func() time.Time { return now }, &fakeClient{eco: registry.EcosystemPyPI, meta: meta})

	res := checker.Evaluate(context.Background(), "pypi", "pkg", "1.0.0")
	if !res.Allowed {
		t.Fatalf("expected allowed: %s", res.Explanation)
	}
	if res.AgeDays == nil || *res.AgeDays < 1090 {
		t.Fatalf("package age not reported from creation timestamp: %v", res.AgeDays)
	}
	if res.VersionAgeDays == nil || *res.VersionAgeDays != 120 {
		t.Fatalf("version age not reported separately: %v", res.VersionAgeDays)
	}
	if res.AgeBasis != supplychain.AgeBasisPackageCreation || res.VersionAgeBasis != supplychain.AgeBasisVersionRelease {
		t.Fatalf("distinct age bases not reported: %q / %q", res.AgeBasis, res.VersionAgeBasis)
	}
}
