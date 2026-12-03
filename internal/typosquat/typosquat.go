// Package typosquat implements deterministic, pure-Go package-name similarity,
// delimiter-collision, combo-squatting, and ASCII/Unicode confusable detection for
// PyPI and npm packages.
//
// Security contract:
//   - Zero ML, LLM, embedding, or network dependencies.
//   - Signals are advisory/monotonic risk indicators only: a low typosquatting risk
//     never relaxes or overrides a hard policy DENY (blocklist, missing digest, age,
//     yanked release, or provenance failure).
package typosquat

import (
	"fmt"
	"strings"
	"unicode"
)

// Risk levels emitted by Evaluate.
const (
	RiskNone   = "NONE"
	RiskLow    = "LOW"
	RiskMedium = "MEDIUM"
	RiskHigh   = "HIGH"

	MaxNameLength = 214
	MaxCorpusSize = 512
)

// Report captures deterministic typosquatting analysis for one candidate package name.
type Report struct {
	Checked      bool     `json:"checked"`
	Ecosystem    string   `json:"ecosystem"`
	Candidate    string   `json:"candidate"`
	Normalized   string   `json:"normalized"`
	RiskLevel    string   `json:"risk_level"`
	ClosestMatch string   `json:"closest_match,omitempty"`
	EditDistance int      `json:"edit_distance,omitempty"`
	Signals      []string `json:"signals,omitempty"`
	Explanation  string   `json:"explanation"`
}

// Options configures optional corpus extensions and strict distance behavior.
type Options struct {
	// ApprovedNames adds organization-internal or policy-watched canonical names.
	ApprovedNames []string
	// MaxDistance caps Damerau-Levenshtein matching (default 2, max 3).
	MaxDistance int
}

var defaultPyPICorpus = []string{
	"requests", "urllib3", "setuptools", "numpy", "pandas", "flask", "django",
	"fastapi", "pydantic", "cryptography", "boto3", "pyyaml", "pillow", "click",
	"pytest", "scipy", "torch", "httpx", "aiohttp", "jinja2", "colorama",
	"packaging", "certifi", "idna", "charset-normalizer", "typing-extensions",
	"six", "beautifulsoup4", "lxml", "sqlalchemy", "redis", "psycopg2",
	"celery", "marshmallow", "protobuf", "grpcio", "pyjwt", "paramiko",
	"uvicorn", "starlette", "werkzeug", "markupsafe", "cryptography", "attrs",
	"pytz", "python-dateutil", "botocore", "tqdm", "rich", "typer",
}

var defaultNPMCorpus = []string{
	"lodash", "express", "react", "react-dom", "axios", "chalk", "commander",
	"typescript", "next", "vue", "webpack", "eslint", "prettier", "debug",
	"dotenv", "uuid", "moment", "dayjs", "zod", "rxjs", "underscore", "async",
	"mkdirp", "glob", "semver", "yargs", "inquirer", "colors", "tslib",
	"classnames", "prop-types", "cors", "body-parser", "mongoose", "prisma",
	"vite", "tailwindcss", "esbuild", "jest", "vitest", "playwright",
	"cookie", "minimist", "rimraf", "cross-env", "node-fetch", "cheerio",
}

var comboSuffixes = []string{
	"-py", "-python", "-js", "-node", "-sdk", "-official", "-cli", "-lib", "-dev", "-pkg",
	"_py", "_python", "_js", "_node", "_official",
}

var comboPrefixes = []string{
	"python-", "py-", "node-", "js-", "official-", "python_", "py_", "node_",
}

// Evaluate computes bounded, deterministic typosquatting risk signals for candidate.
func Evaluate(ecosystem, candidate string, opts Options) Report {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	trimmed := strings.ToLower(strings.TrimSpace(candidate))
	rep := Report{
		Checked:    true,
		Ecosystem:  eco,
		Candidate:  candidate,
		Normalized: trimmed,
		RiskLevel:  RiskNone,
	}
	if trimmed == "" || len(trimmed) > MaxNameLength {
		rep.Signals = []string{"INVALID_OR_OVERSIZED_NAME"}
		rep.Explanation = "package name is empty or exceeds bound"
		return rep
	}

	corpus := buildCorpus(eco, opts.ApprovedNames)
	maxDist := opts.MaxDistance
	if maxDist <= 0 {
		maxDist = 2
	}
	if maxDist > 3 {
		maxDist = 3
	}

	// Unscope npm names so @evil/lodash still checks bare similarity against lodash.
	bareCandidate := stripNPMScope(trimmed)
	rep.Normalized = collapseSeparators(bareCandidate)

	// Non-ASCII characters inside package names are immediate high-risk confusables.
	for _, r := range trimmed {
		if r > unicode.MaxASCII {
			rep.RiskLevel = RiskHigh
			rep.Signals = append(rep.Signals, "NON_ASCII_HOMOGLYPH")
			break
		}
	}

	// Exact match in corpus (without scope trickery) is known-target baseline.
	for _, target := range corpus {
		if bareCandidate == target && bareCandidate == trimmed {
			if len(rep.Signals) == 0 {
				rep.Explanation = "matches known ecosystem reference package directly"
				return rep
			}
		}
	}

	candSkeleton := confusableSkeleton(rep.Normalized)
	bestDist := maxDist + 1
	bestMatch := ""

	for _, target := range corpus {
		targetBare := stripNPMScope(target)
		targetCollapsed := collapseSeparators(targetBare)
		if trimmed == target {
			continue
		}

		// 1. Delimiter collision (e.g. req_uests vs requests, python.dateutil vs python-dateutil).
		if rep.Normalized == targetCollapsed && bareCandidate != targetBare {
			rep.Signals = appendUnique(rep.Signals, "DELIMITER_COLLISION")
			rep.ClosestMatch = target
			rep.EditDistance = 0
			rep.RiskLevel = maxRisk(rep.RiskLevel, RiskHigh)
			continue
		}

		// 2. Scoped shadowing (e.g. @untrusted/lodash mimicking lodash).
		if strings.HasPrefix(trimmed, "@") && bareCandidate == targetBare && target != trimmed {
			rep.Signals = appendUnique(rep.Signals, "SCOPED_TARGET_SHADOW")
			rep.ClosestMatch = target
			rep.EditDistance = 0
			rep.RiskLevel = maxRisk(rep.RiskLevel, RiskHigh)
			continue
		}

		// 3. Visual confusable skeleton match (e.g. 1odash vs lodash, rn vs m).
		if len(targetCollapsed) >= 4 && candSkeleton == confusableSkeleton(targetCollapsed) && rep.Normalized != targetCollapsed {
			rep.Signals = appendUnique(rep.Signals, "VISUAL_CONFUSABLE")
			if rep.ClosestMatch == "" {
				rep.ClosestMatch = target
			}
			rep.RiskLevel = maxRisk(rep.RiskLevel, RiskHigh)
		}

		// 4. Combo-squatting prefixes/suffixes wrapping a popular package.
		if hasComboAffix(bareCandidate, targetBare) {
			rep.Signals = appendUnique(rep.Signals, "COMBO_SQUAT_AFFIX")
			if rep.ClosestMatch == "" {
				rep.ClosestMatch = target
			}
			rep.RiskLevel = maxRisk(rep.RiskLevel, RiskMedium)
		}

		// 5. Bounded Damerau-Levenshtein edit distance.
		effectiveMax := maxDist
		if len(targetBare) < 6 && effectiveMax > 1 {
			effectiveMax = 1
		}
		if len(targetBare) < 4 {
			continue
		}
		d := damerauLevenshtein(bareCandidate, targetBare)
		if d > 0 && d <= effectiveMax && d < bestDist {
			bestDist = d
			bestMatch = target
		}
	}

	if bestMatch != "" && bestDist <= maxDist {
		rep.ClosestMatch = bestMatch
		rep.EditDistance = bestDist
		rep.Signals = appendUnique(rep.Signals, fmt.Sprintf("EDIT_DISTANCE_%d", bestDist))
		if bestDist == 1 {
			rep.RiskLevel = maxRisk(rep.RiskLevel, RiskHigh)
		} else {
			rep.RiskLevel = maxRisk(rep.RiskLevel, RiskMedium)
		}
	}

	if rep.ClosestMatch != "" {
		rep.Explanation = fmt.Sprintf("candidate %q resembles known target %q (%s)", candidate, rep.ClosestMatch, strings.Join(rep.Signals, ", "))
	} else if len(rep.Signals) > 0 {
		rep.Explanation = fmt.Sprintf("candidate %q triggered lexical risk signals (%s)", candidate, strings.Join(rep.Signals, ", "))
	} else {
		rep.Explanation = "no deterministic typosquatting or confusable similarity signals detected against configured corpus"
	}
	return rep
}

func buildCorpus(eco string, extra []string) []string {
	var base []string
	switch eco {
	case "pypi":
		base = defaultPyPICorpus
	case "npm":
		base = defaultNPMCorpus
	default:
		base = append(append([]string(nil), defaultPyPICorpus...), defaultNPMCorpus...)
	}
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm != "" {
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				out = append(out, norm)
			}
		}
	}
	for _, s := range extra {
		if len(out) >= MaxCorpusSize {
			break
		}
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm != "" && len(norm) <= MaxNameLength {
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				out = append(out, norm)
			}
		}
	}
	return out
}

func stripNPMScope(name string) string {
	if strings.HasPrefix(name, "@") {
		if idx := strings.IndexByte(name, '/'); idx >= 0 && idx+1 < len(name) {
			return name[idx+1:]
		}
	}
	return name
}

func collapseSeparators(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '-' || r == '_' || r == '.' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func confusableSkeleton(s string) string {
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '0':
			b.WriteByte('o')
		case '1', 'i':
			b.WriteByte('l')
		case '5':
			b.WriteByte('s')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hasComboAffix(candidate, target string) bool {
	if len(target) < 4 || candidate == target {
		return false
	}
	for _, suf := range comboSuffixes {
		if candidate == target+suf {
			return true
		}
	}
	for _, pre := range comboPrefixes {
		if candidate == pre+target {
			return true
		}
	}
	return false
}

// damerauLevenshtein computes Optimal String Alignment distance in O(len(a)*len(b)).
func damerauLevenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := d[i-1][j] + 1
			ins := d[i][j-1] + 1
			sub := d[i-1][j-1] + cost
			best := del
			if ins < best {
				best = ins
			}
			if sub < best {
				best = sub
			}
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				trans := d[i-2][j-2] + cost
				if trans < best {
					best = trans
				}
			}
			d[i][j] = best
		}
	}
	return d[la][lb]
}

func maxRisk(a, b string) string {
	rank := func(r string) int {
		switch r {
		case RiskHigh:
			return 3
		case RiskMedium:
			return 2
		case RiskLow:
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func appendUnique(in []string, v string) []string {
	for _, item := range in {
		if item == v {
			return in
		}
	}
	return append(in, v)
}
