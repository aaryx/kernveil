package buildinfo

import "testing"

func TestCurrentDefaultsAndOverrides(t *testing.T) {
	origVer, origCommit, origCh, origStatus, origMod, origEpoch := Version, Commit, Channel, BuildStatus, ModulePath, SourceDateEpoch
	t.Cleanup(func() {
		Version, Commit, Channel, BuildStatus, ModulePath, SourceDateEpoch = origVer, origCommit, origCh, origStatus, origMod, origEpoch
	})

	info := Current()
	if info.Version != DefaultDevVersion {
		t.Fatalf("Version = %q, want %q", info.Version, DefaultDevVersion)
	}
	if info.Channel != "dev" || info.BuildStatus != "unreleased-dev" {
		t.Fatalf("unexpected dev defaults: %+v", info)
	}
	if info.ModulePath != DefaultModulePath {
		t.Fatalf("ModulePath = %q, want %q", info.ModulePath, DefaultModulePath)
	}

	Version = "v0.7.0-rc.1"
	Commit = "abc1234"
	Channel = "dev"
	BuildStatus = "unreleased-dev"
	SourceDateEpoch = "1700000000"
	rc := Current()
	if rc.Channel != "rc" || rc.BuildStatus != "pre-release" || rc.Commit != "abc1234" {
		t.Fatalf("unexpected rc info: %+v", rc)
	}
	if rc.BuildTimestamp != "2023-11-14T22:13:20Z" {
		t.Fatalf("BuildTimestamp = %q, want UTC RFC3339", rc.BuildTimestamp)
	}

	Version = "v0.7.0"
	Channel = ""
	BuildStatus = ""
	SourceDateEpoch = "invalid"
	rel := Current()
	if rel.Channel != "release" || rel.BuildStatus != "release" || rel.BuildTimestamp != "" {
		t.Fatalf("unexpected release info: %+v", rel)
	}
}

func TestParseSemverTag(t *testing.T) {
	valid := []string{"v0.7.0-rc.1", "v0.7.0", "v1.2.3-alpha.1", "v0.7.0-rc.1-dev"}
	for _, v := range valid {
		parsed, err := ParseSemverTag(v)
		if err != nil {
			t.Fatalf("ParseSemverTag(%q) unexpected err: %v", v, err)
		}
		if parsed.Raw != v {
			t.Fatalf("Raw = %q, want %q", parsed.Raw, v)
		}
	}

	invalid := []string{"", "0.7.0", "v01.0.0", "v0.7", "v0.7.0-", "v0.7.0-rc 1", "v0.7.-1", "va.b.c"}
	for _, v := range invalid {
		if _, err := ParseSemverTag(v); err == nil {
			t.Fatalf("ParseSemverTag(%q) succeeded, want error", v)
		}
	}
}

func FuzzParseVersion(f *testing.F) {
	for _, seed := range []string{"v0.7.0-rc.1", "v0.7.0", "v1.2.3-alpha.1", "bad", "v01.0.0", "v0.0.0-"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		parsed, err := ParseSemverTag(input)
		if err == nil {
			if parsed.Raw == "" || parsed.Major < 0 || parsed.Minor < 0 || parsed.Patch < 0 {
				t.Fatalf("invalid parsed semver: %+v", parsed)
			}
		}
	})
}
