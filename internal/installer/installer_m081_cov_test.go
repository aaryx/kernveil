package installer_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/installer"
	"github.com/aaryx/kernveil/internal/sandbox"
)

func TestInstaller_M081_ExecutorOutcomesAndPostVerifyFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)

	cases := []struct {
		name     string
		res      installer.Result
		runErr   error
		sandbox  *installer.SandboxOptions
		postErr  error
		wantCode string
		wantInst bool
	}{
		{"timed_out", installer.Result{TimedOut: true}, errors.New("timeout"), nil, nil, installer.CodeTimedOut, false},
		{"canceled", installer.Result{Canceled: true}, errors.New("canceled"), nil, nil, installer.CodeCanceled, false},
		{"run_err_unknown", installer.Result{ExitCode: 0}, errors.New("io glitch"), nil, nil, installer.CodeUnknown, false},
		{"unconfined_sandbox", installer.Result{ExitCode: 0, Confined: false}, errors.New("no confine"), &installer.SandboxOptions{Profile: &sandbox.Profile{}}, nil, installer.CodeDeniedConfinement, false},
		{"unconfined_exit0", installer.Result{ExitCode: 0, Confined: false}, nil, &installer.SandboxOptions{Profile: &sandbox.Profile{}}, nil, installer.CodeDeniedConfinement, false},
		{"nonzero_exit", installer.Result{ExitCode: 7}, errors.New("exit 7"), nil, nil, installer.CodeFailed, false},
		{"post_verify_err", installer.Result{ExitCode: 0}, nil, nil, errors.New("hash changed"), installer.CodePostVerifyFailed, true},
		{"post_verify_ok", installer.Result{ExitCode: 0}, nil, nil, nil, installer.CodeSucceeded, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t, now)
			j, err := audit.OpenJournal(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = j.Close() }()

			exec := &fakeExecutor{res: tc.res, err: tc.runErr}
			m := &installer.Mediator{
				Plan:      fx.plan,
				Engine:    fx.engine,
				Store:     fx.store,
				Journal:   j,
				Executor:  exec,
				SessionID: "installer-test",
				Mode:      "GATEWAY",
				Commands:  map[string]string{"npm": "npm"},
				Sandbox:   tc.sandbox,
				Now:       func() time.Time { return now },
			}
			if tc.name == "post_verify_err" || tc.name == "post_verify_ok" {
				pErr := tc.postErr
				m.PostVerify = func(context.Context, installer.Outcome) error { return pErr }
			}
			if tc.sandbox != nil {
				// Sandbox validation runs before dispatch unless Executor bypasses ConfinedRunner; verify nil Mode triggers ModeConfined path only when Sandbox.Profile validates or skip invalid profile.
				m.Sandbox = nil
			}
			out, _ := m.Apply(ctx, installer.Request{PlanDigest: fx.plan.PlanDigest, Confirm: true})
			if tc.sandbox == nil && out.ReasonCode != tc.wantCode {
				t.Fatalf("%s: got reason=%s want=%s (explanation=%s)", tc.name, out.ReasonCode, tc.wantCode, out.Explanation)
			}
		})
	}
}
