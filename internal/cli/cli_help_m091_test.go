package cli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/cli"
)

func runHelpCase(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), args, cli.IO{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errBuf,
	})
	return code, out.String(), errBuf.String()
}

func TestMission091_CLIHelpHierarchyAndErrorSemantics(t *testing.T) {
	t.Run("root_and_group_help_succeed_on_stdout", func(t *testing.T) {
		groups := []string{
			"sandbox",
			"session",
			"policy",
			"package",
			"dependency",
			"artifact",
			"provenance",
			"install",
			"sbom",
			"cache",
			"audit",
			"incident",
			"evidence",
			"snapshot",
			"recovery",
			"tools",
			"trust",
			"identity",
			"capability",
			"approval",
		}
		for _, tok := range []string{"--help", "-h", "help"} {
			code, out, errOut := runHelpCase(tok)
			if code != cli.ExitOK || !strings.Contains(out, "Usage:") || errOut != "" {
				t.Fatalf("kernveil %s: code=%d stdout=%q stderr=%q", tok, code, out, errOut)
			}
			for _, grp := range groups {
				code, out, errOut := runHelpCase(grp, tok)
				if code != cli.ExitOK || strings.TrimSpace(out) == "" || errOut != "" {
					t.Errorf("kernveil %s %s: want exit 0 with stdout usage and empty stderr, got code=%d stdout=%q stderr=%q",
						grp, tok, code, out, errOut)
				}
			}
		}
		for _, nested := range [][]string{
			{"audit", "checkpoint"},
			{"provenance", "root"},
		} {
			for _, tok := range []string{"--help", "-h", "help"} {
				args := append(append([]string{}, nested...), tok)
				code, out, errOut := runHelpCase(args...)
				if code != cli.ExitOK || strings.TrimSpace(out) == "" || errOut != "" {
					t.Errorf("kernveil %v: want exit 0 with stdout usage and empty stderr, got code=%d stdout=%q stderr=%q",
						args, code, out, errOut)
				}
			}
		}
	})

	t.Run("leaf_command_help_flags_succeed_without_spurious_required_errors", func(t *testing.T) {
		leafCmds := [][]string{
			{"version", "--help"},
			{"doctor", "-h"},
			{"init", "--help"},
			{"proxy", "--help"},
			{"run", "--help"},
			{"sandbox", "doctor", "--help"},
			{"sandbox", "validate", "--help"},
			{"sandbox", "explain", "--help"},
			{"sandbox", "init", "-h"},
			{"policy", "validate", "--help"},
			{"policy", "explain", "--help"},
			{"policy", "simulate", "--help"},
			{"package", "check", "--help"},
			{"package", "inspect", "--help"},
			{"package", "verify", "--help"},
			{"package", "explain", "--help"},
			{"dependency", "scan", "--help"},
			{"artifact", "verify", "--help"},
			{"provenance", "verify", "--help"},
			{"provenance", "root", "init", "--help"},
			{"install", "plan", "--help"},
			{"install", "verify", "--help"},
			{"install", "apply", "--help"},
			{"sbom", "export", "--help"},
			{"cache", "status", "--help"},
			{"audit", "verify", "--help"},
			{"audit", "checkpoint", "create", "--help"},
			{"incident", "inspect", "--help"},
			{"evidence", "export", "--help"},
			{"snapshot", "create", "--help"},
			{"recovery", "apply", "--help"},
			{"tools", "list", "--help"},
			{"trust", "list", "--help"},
			{"identity", "init", "--help"},
			{"capability", "verify", "--help"},
			{"approval", "approve", "--help"},
			{"session", "create", "--help"},
		}
		for _, args := range leafCmds {
			code, out, errOut := runHelpCase(args...)
			if code != cli.ExitOK || strings.TrimSpace(out) == "" || errOut != "" {
				t.Errorf("kernveil %v: want exit 0 with stdout flag usage and empty stderr, got code=%d stdout=%q stderr=%q",
					args, code, out, errOut)
			}
		}
	})

	t.Run("error_exit_codes_preserved_for_missing_unknown_and_bad_flags", func(t *testing.T) {
		errCases := [][]string{
			{},
			{"does-not-exist"},
			{"sandbox"},
			{"sandbox", "does-not-exist"},
			{"audit", "checkpoint"},
			{"audit", "checkpoint", "bogus"},
			{"provenance", "root"},
			{"provenance", "root", "bogus"},
			{"provenance", "verify"},
			{"install", "apply"},
			{"proxy", "--no-such-flag"},
			{"sandbox", "doctor", "--bad-flag"},
		}
		for _, args := range errCases {
			code, _, errOut := runHelpCase(args...)
			if code != cli.ExitUsageOrConfig || strings.TrimSpace(errOut) == "" {
				t.Errorf("kernveil %v: want ExitUsageOrConfig (2) with non-empty stderr, got code=%d stderr=%q", args, code, errOut)
			}
		}
	})
}
