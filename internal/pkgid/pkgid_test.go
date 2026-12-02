package pkgid_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/pkgid"
)

func TestParsePyPIPackageIdentity(t *testing.T) {
	cases := []struct {
		spec      string
		canonical string
		kind      pkgid.ConstraintKind
		version   string
		source    pkgid.SourceKind
		wantErr   bool
	}{
		{spec: "Django", canonical: "django", kind: pkgid.ConstraintNone},
		{spec: "My_Pkg..Name", canonical: "my-pkg-name", kind: pkgid.ConstraintNone},
		{spec: "requests==2.31.0", canonical: "requests", kind: pkgid.ConstraintExact, version: "2.31.0"},
		{spec: "Requests[security]==2.31.0", canonical: "requests", kind: pkgid.ConstraintExact, version: "2.31.0"},
		{spec: "pkg===1.0.0", canonical: "pkg", kind: pkgid.ConstraintExact, version: "1.0.0"},
		{spec: "pkg==1.0.0rc1", canonical: "pkg", kind: pkgid.ConstraintExact, version: "1.0.0rc1"},
		{spec: "pkg==1.0.0-alpha1", canonical: "pkg", kind: pkgid.ConstraintExact, version: "1.0.0a1"},
		{spec: "pkg==1.0.*", canonical: "pkg", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "pkg>=1.0,<2", canonical: "pkg", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "pkg~=1.4.2", canonical: "pkg", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "pkg @ https://example.test/pkg.whl", canonical: "pkg", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceDirectURL},
		{spec: "-e .", source: pkgid.SourceEditable, kind: pkgid.ConstraintDirectReferenceUnsupported},
		{spec: "requests==2.31.0; python_version>'3.8'", wantErr: true},
		{spec: "", wantErr: true},
		{spec: "../evil", wantErr: true},
		{spec: "pkg/../../etc", wantErr: true},
		{spec: "pkg[", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.spec, func(t *testing.T) {
			id, err := pkgid.Parse("pypi", tc.spec, pkgid.Options{})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got identity %+v", id)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.canonical != "" && id.CanonicalName != tc.canonical {
				t.Fatalf("canonical = %q, want %q", id.CanonicalName, tc.canonical)
			}
			if id.ConstraintKind != tc.kind {
				t.Fatalf("constraint kind = %q, want %q", id.ConstraintKind, tc.kind)
			}
			if id.ExactVersion != tc.version {
				t.Fatalf("exact version = %q, want %q", id.ExactVersion, tc.version)
			}
			if tc.source != "" && id.SourceKind != tc.source {
				t.Fatalf("source = %q, want %q", id.SourceKind, tc.source)
			}
			if id.RegistryID != pkgid.RegistryPyPI {
				t.Fatalf("registry id = %q", id.RegistryID)
			}
		})
	}
}

func TestParseNPMPackageIdentity(t *testing.T) {
	cases := []struct {
		spec      string
		canonical string
		kind      pkgid.ConstraintKind
		version   string
		source    pkgid.SourceKind
		wantErr   bool
	}{
		{spec: "lodash", canonical: "lodash", kind: pkgid.ConstraintNone},
		{spec: "@scope/pkg", canonical: "@scope/pkg", kind: pkgid.ConstraintNone},
		{spec: "lodash@4.17.21", canonical: "lodash", kind: pkgid.ConstraintExact, version: "4.17.21"},
		{spec: "@scope/pkg@1.2.3", canonical: "@scope/pkg", kind: pkgid.ConstraintExact, version: "1.2.3"},
		{spec: "@scope/pkg@1.2.3-beta.1", canonical: "@scope/pkg", kind: pkgid.ConstraintExact, version: "1.2.3-beta.1"},
		{spec: "lodash@^4.17.0", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "lodash@~4.17", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "lodash@4.x", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "lodash@latest", kind: pkgid.ConstraintDistTagUnsupported},
		{spec: "lodash@npm:underscore@1.13.6", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceAlias, version: "1.13.6"},
		{spec: "lodash@git+https://example.test/lodash.git", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceGit},
		{spec: "lodash@file:../lodash.tgz", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceLocalArchive},
		{spec: "lodash@file:../lodash", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceLocalDirectory},
		{spec: "lodash@workspace:*", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceWorkspace},
		{spec: "lodash@https://example.test/lodash.tgz", kind: pkgid.ConstraintDirectReferenceUnsupported, source: pkgid.SourceDirectURL},
		{spec: "Lodash", wantErr: true},
		{spec: "@Scope/pkg", wantErr: true},
		{spec: "lodash@4.17", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "lodash@01.2.3", kind: pkgid.ConstraintRangeUnsupported},
		{spec: "../evil", wantErr: true},
		{spec: "@scope/../escape", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.spec, func(t *testing.T) {
			id, err := pkgid.Parse("npm", tc.spec, pkgid.Options{})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", id)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.canonical != "" && id.CanonicalName != tc.canonical {
				t.Fatalf("canonical = %q, want %q", id.CanonicalName, tc.canonical)
			}
			if id.ConstraintKind != tc.kind {
				t.Fatalf("constraint kind = %q, want %q", id.ConstraintKind, tc.kind)
			}
			if id.ExactVersion != tc.version {
				t.Fatalf("exact version = %q, want %q", id.ExactVersion, tc.version)
			}
			if tc.source != "" && id.SourceKind != tc.source {
				t.Fatalf("source = %q, want %q", id.SourceKind, tc.source)
			}
		})
	}
}

func TestRegistryIdentityIsExplicit(t *testing.T) {
	if _, err := pkgid.Parse("npm", "lodash@4.17.21", pkgid.Options{RegistryID: "evil.example"}); !errors.Is(err, pkgid.ErrUnknownRegistry) {
		t.Fatalf("expected unknown registry rejection, got %v", err)
	}
	if _, err := pkgid.Parse("npm", "lodash@4.17.21", pkgid.Options{AllowCustomRegistry: true}); err == nil {
		t.Fatal("expected custom registry without URL to fail")
	}
	id, err := pkgid.Parse("npm", "lodash@4.17.21", pkgid.Options{
		AllowCustomRegistry: true,
		RegistryID:          "corp",
		RegistryURL:         "https://npm.corp.example",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id.RegistryID != "corp" || id.RegistryURL != "https://npm.corp.example" {
		t.Fatalf("explicit registry binding lost: %+v", id)
	}
}

func TestIdentityPURLAndBound(t *testing.T) {
	py, err := pkgid.Parse("pypi", "Django==4.2.0", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := py.PURL(); got != "pkg:pypi/django@4.2.0" {
		t.Fatalf("purl = %q", got)
	}
	if !py.RegistryBound() {
		t.Fatal("expected registry-bound identity")
	}
	npm, err := pkgid.Parse("npm", "@scope/pkg@1.2.3", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := npm.PURL(); got != "pkg:npm/%40scope/pkg@1.2.3" {
		t.Fatalf("purl = %q", got)
	}
	unbound, err := pkgid.Parse("npm", "lodash@^4", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if unbound.RegistryBound() {
		t.Fatal("range constraint must not be registry-bound")
	}
}

func TestNormalizeExactVersionStrictness(t *testing.T) {
	for _, v := range []string{"1.0", "1.0.0", "1.0.0rc1", "2!1.0.0.post1", "1.0.0+local.1"} {
		if out, err := pkgid.NormalizeExactVersion("pypi", v); err != nil || out == "" {
			t.Fatalf("pypi version %q rejected: %v", v, err)
		}
	}
	for _, v := range []string{"", "1..0", "1.0.0-", "v", "1.0.0+", "1.0.0.dev"} {
		if _, err := pkgid.NormalizeExactVersion("pypi", v); err == nil {
			t.Fatalf("pypi version %q unexpectedly accepted", v)
		}
	}
	for _, v := range []string{"0.0.1", "1.2.3-rc.1", "1.2.3+build.5"} {
		if _, err := pkgid.NormalizeExactVersion("npm", v); err != nil {
			t.Fatalf("npm version %q rejected: %v", v, err)
		}
	}
	for _, v := range []string{"1", "1.2", "01.2.3", "1.02.3", "1.2.3-", "1.2.3-.."} {
		if _, err := pkgid.NormalizeExactVersion("npm", v); err == nil {
			t.Fatalf("npm version %q unexpectedly accepted", v)
		}
	}
}

func TestParseNeverAppliesCrossEcosystemRules(t *testing.T) {
	// A name that is valid under PEP 503 normalization must not become valid npm.
	if _, err := pkgid.Parse("npm", "My_Pkg", pkgid.Options{}); err == nil {
		t.Fatal("npm must not accept PEP 503 normalization of an uppercase/underscore name")
	}
	// A scoped npm name is not a valid PyPI name.
	if _, err := pkgid.Parse("pypi", "@scope/pkg@1.0.0", pkgid.Options{}); err == nil {
		t.Fatal("PyPI must not accept scoped npm syntax")
	}
	if _, err := pkgid.Parse("rubygems", "rails", pkgid.Options{}); !errors.Is(err, pkgid.ErrUnknownEcosystem) {
		t.Fatalf("expected unsupported ecosystem error, got %v", err)
	}
}

func TestParseRejectsOversizedAndControlCharacters(t *testing.T) {
	if _, err := pkgid.Parse("pypi", strings.Repeat("a", 600), pkgid.Options{}); err == nil {
		t.Fatal("expected oversized reference rejection")
	}
	if _, err := pkgid.Parse("pypi", "pkg\n==1.0.0", pkgid.Options{}); err == nil {
		t.Fatal("expected control-character rejection")
	}
}

func FuzzParsePackageIdentity(f *testing.F) {
	f.Add("pypi", "requests==2.31.0")
	f.Add("npm", "@scope/pkg@1.2.3")
	f.Add("npm", "lodash@^4.17.0")
	f.Add("pypi", "pkg @ https://example.test/x")
	f.Fuzz(func(t *testing.T, eco, spec string) {
		id, err := pkgid.Parse(eco, spec, pkgid.Options{})
		if err != nil {
			return
		}
		if id.CanonicalName == "" {
			t.Fatalf("accepted identity without canonical name: %+v", id)
		}
		if id.ConstraintKind == pkgid.ConstraintExact && id.ExactVersion == "" {
			t.Fatalf("EXACT constraint without version: %+v", id)
		}
		if id.ConstraintKind != pkgid.ConstraintExact && id.ExactVersion != "" {
			t.Fatalf("non-EXACT constraint carried exact version: %+v", id)
		}
	})
}
