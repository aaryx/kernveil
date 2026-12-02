package capability_test

import (
	"testing"

	"github.com/kernveil/kernveil/internal/capability"
)

func TestMatrix_SupportedMediatedSet(t *testing.T) {
	supported := []string{"initialize", "ping", "tools/list", "tools/call"}
	for _, m := range supported {
		e, ok := capability.Lookup("2026-07-28", m, capability.DirClientToServer)
		if !ok {
			t.Fatalf("%s missing from matrix", m)
		}
		if e.Support == capability.DeniedDefault {
			t.Fatalf("%s must be supported", m)
		}
		if e.Authorization == "" || e.Failure == "" {
			t.Fatalf("%s missing authorization/failure contract", m)
		}
	}
}

func TestMatrix_UnsupportedCapabilitiesDenied(t *testing.T) {
	denied := []struct {
		method string
		dir    capability.Direction
	}{
		{"resources/list", capability.DirClientToServer},
		{"resources/read", capability.DirClientToServer},
		{"prompts/list", capability.DirClientToServer},
		{"completion/complete", capability.DirClientToServer},
		{"sampling/createMessage", capability.DirServerToClient},
		{"elicitation/create", capability.DirServerToClient},
		{"roots/list", capability.DirServerToClient},
	}
	for _, d := range denied {
		if !capability.IsDenied("2026-07-28", d.method, d.dir) {
			t.Fatalf("%s (%s) must be denied by default", d.method, d.dir)
		}
	}
	// Unknown methods are denied by default as well.
	if !capability.IsDenied("2026-07-28", "vendor/unknown", capability.DirClientToServer) {
		t.Fatal("unknown method must be denied by default")
	}
}

func TestMatrix_NotificationsAreNotAuthorization(t *testing.T) {
	for _, m := range []string{"notifications/initialized", "notifications/cancelled"} {
		e, ok := capability.Lookup("2026-07-28", m, capability.DirClientNotification)
		if !ok || e.Support != capability.SupportedLifecycle {
			t.Fatalf("%s lifecycle notification missing", m)
		}
	}
	e, ok := capability.Lookup("2026-07-28", "notifications/tools/list_changed", capability.DirServerNotification)
	if !ok || e.Support != capability.SupportedObserved {
		t.Fatal("tools/list_changed must be observed only")
	}
}
