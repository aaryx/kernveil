// Package buildinfo holds deterministic, link-time injectable release and
// build provenance metadata for the KERNVEIL CLI.
package buildinfo

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultModulePath is the canonical Go module path anchored to the public repository.
	DefaultModulePath = "github.com/aaryx/kernveil"

	// DefaultDevVersion is used when a binary is compiled directly without release ldflags.
	DefaultDevVersion = "v0.8.0-rc.3-dev"
)

// These variables are intentionally un-const so release builds can inject exact
// values deterministically via `-ldflags "-X github.com/aaryx/kernveil/internal/buildinfo.<Var>=..."`
// without altering runtime behavior or introducing wall-clock nondeterminism.
var (
	Version         = DefaultDevVersion
	Commit          = "unknown"
	Channel         = "dev"
	BuildStatus     = "unreleased-dev"
	ModulePath      = DefaultModulePath
	SourceDateEpoch = ""
)

// Info describes the compiled binary's version, build metadata, and platform context.
type Info struct {
	Version        string `json:"version"`
	Commit         string `json:"commit"`
	Channel        string `json:"channel"`
	BuildStatus    string `json:"build_status"`
	ModulePath     string `json:"module_path"`
	BuildTimestamp string `json:"build_timestamp,omitempty"`
	GoVersion      string `json:"go_version"`
	GOOS           string `json:"goos"`
	GOARCH         string `json:"goarch"`
}

// Current returns normalized build metadata derived strictly from compile-time
// and explicit SOURCE_DATE_EPOCH values (never ambient clock reads).
func Current() Info {
	ver := strings.TrimSpace(Version)
	if ver == "" {
		ver = DefaultDevVersion
	}
	commit := strings.TrimSpace(Commit)
	if commit == "" {
		commit = "unknown"
	}
	mod := strings.TrimSpace(ModulePath)
	if mod == "" {
		mod = DefaultModulePath
	}

	channel := strings.TrimSpace(Channel)
	status := strings.TrimSpace(BuildStatus)
	if channel == "" || channel == "dev" {
		if strings.Contains(ver, "-rc.") || strings.Contains(ver, "-alpha") || strings.Contains(ver, "-beta") {
			if strings.HasSuffix(ver, "-dev") {
				channel = "dev"
			} else {
				channel = "rc"
			}
		} else if !strings.HasSuffix(ver, "-dev") && strings.HasPrefix(ver, "v") {
			channel = "release"
		} else {
			channel = "dev"
		}
	}
	if status == "" || status == "unreleased-dev" {
		switch channel {
		case "rc":
			status = "pre-release"
		case "release":
			status = "release"
		default:
			status = "unreleased-dev"
		}
	}

	var buildTS string
	if rawEpoch := strings.TrimSpace(SourceDateEpoch); rawEpoch != "" {
		if sec, err := strconv.ParseInt(rawEpoch, 10, 64); err == nil && sec >= 0 {
			buildTS = time.Unix(sec, 0).UTC().Format(time.RFC3339)
		}
	}

	return Info{
		Version:        ver,
		Commit:         commit,
		Channel:        channel,
		BuildStatus:    status,
		ModulePath:     mod,
		BuildTimestamp: buildTS,
		GoVersion:      runtime.Version(),
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
	}
}

// ParseSemverTag validates a canonical release/pre-release tag string (`vMAJOR.MINOR.PATCH`
// with optional `-rc.N` / `-alpha.N` / `-beta.N` / `-dev` suffix).
func ParseSemverTag(raw string) (Semver, error) {
	s := strings.TrimSpace(raw)
	if len(s) < 6 || s[0] != 'v' {
		return Semver{}, fmt.Errorf("invalid version %q: must begin with 'v'", raw)
	}
	body := s[1:]
	var prerelease string
	if idx := strings.IndexByte(body, '-'); idx >= 0 {
		prerelease = body[idx+1:]
		body = body[:idx]
		if prerelease == "" || strings.ContainsAny(prerelease, " \t\r\n/\\") {
			return Semver{}, fmt.Errorf("invalid prerelease label in %q", raw)
		}
	}
	parts := strings.Split(body, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("invalid version core %q: want MAJOR.MINOR.PATCH", raw)
	}
	major, err := parseStrictUint(parts[0])
	if err != nil {
		return Semver{}, fmt.Errorf("invalid major in %q: %w", raw, err)
	}
	minor, err := parseStrictUint(parts[1])
	if err != nil {
		return Semver{}, fmt.Errorf("invalid minor in %q: %w", raw, err)
	}
	patch, err := parseStrictUint(parts[2])
	if err != nil {
		return Semver{}, fmt.Errorf("invalid patch in %q: %w", raw, err)
	}
	return Semver{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: prerelease,
		Raw:        s,
	}, nil
}

// Semver represents a parsed KERNVEIL semantic version tag.
type Semver struct {
	Major      int    `json:"major"`
	Minor      int    `json:"minor"`
	Patch      int    `json:"patch"`
	Prerelease string `json:"prerelease,omitempty"`
	Raw        string `json:"raw"`
}

func parseStrictUint(s string) (int, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("invalid integer component %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit character in %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("out-of-range component %q", s)
	}
	return v, nil
}
