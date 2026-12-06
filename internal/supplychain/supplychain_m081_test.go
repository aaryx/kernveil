package supplychain

import (
	"context"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/registry"
)

type stubRegistryClient struct {
	eco  string
	meta registry.PackageMetadata
	err  error
}

func (s stubRegistryClient) Ecosystem() string { return s.eco }
func (s stubRegistryClient) FetchMetadata(_ context.Context, _, _ string) (registry.PackageMetadata, error) {
	return s.meta, s.err
}

func TestSupplyChain_M081_InvalidRequestMissingClientAndAllowlist(t *testing.T) {
	ctx := context.Background()
	now := func() time.Time { return time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) }

	// 1. Missing client for ecosystem -> StatusRegistryUnavailable.
	cNoClient := NewChecker(config.SupplyChainConfig{}, now)
	resNoClient := cNoClient.Evaluate(ctx, "npm", "lodash", "4.17.21")
	if resNoClient.Allowed || resNoClient.Status != StatusRegistryUnavailable {
		t.Fatalf("expected StatusRegistryUnavailable, got %+v", resNoClient)
	}

	// 2. Invalid package name -> StatusInvalidRequest.
	resBadName := cNoClient.Evaluate(ctx, "pypi", "bad package!!", "1.0.0")
	if resBadName.Allowed || resBadName.Status != StatusInvalidRequest {
		t.Fatalf("expected StatusInvalidRequest, got %+v", resBadName)
	}

	// 3. Explicitly allowlisted existing package -> StatusExplicitlyAllowed.
	cAllow := NewChecker(config.SupplyChainConfig{
		PyPIAllowlist:     []string{"my-internal-pkg"},
		MinPackageAgeDays: 30,
	}, now, stubRegistryClient{
		eco: "pypi",
		meta: registry.PackageMetadata{
			Ecosystem: "pypi", RequestedName: "my-internal-pkg", CanonicalName: "my-internal-pkg",
			Exists: true, VersionExists: true, ResolvedVer: "1.0.0",
		},
	})
	resAllow := cAllow.Evaluate(ctx, "pypi", "my-internal-pkg", "1.0.0")
	if !resAllow.Allowed || resAllow.Status != StatusExplicitlyAllowed {
		t.Fatalf("expected StatusExplicitlyAllowed, got %+v", resAllow)
	}
}
