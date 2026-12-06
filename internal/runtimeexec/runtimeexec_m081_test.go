package runtimeexec

import (
	"context"
	"testing"
)

func TestRuntimeExec_M081_ValidationAndUnsupportedFailures(t *testing.T) {
	for _, spec := range []Spec{
		{Mode: ModeUnconfined, Command: ""},
		{Mode: "INVALID_MODE", Command: "echo"},
		{Mode: ModeConfined, Command: "echo"},
		{Mode: ModeConfined, Command: "echo", Profile: nil, AuditPath: "a"},
	} {
		if err := spec.Validate(); err == nil {
			t.Errorf("expected Spec.Validate failure for %+v", spec)
		}
		if _, err := Start(context.Background(), spec); err == nil {
			t.Errorf("expected Start failure for %+v", spec)
		}
	}
}
