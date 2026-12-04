package sandbox

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateHostContextBlocksSnapshotAndRecoveryAccess(t *testing.T) {
	// Use POSIX-rooted paths matching Profile schema rules across both Windows and Linux.
	snapDir := "/var/kernveil/snapshots"
	recDir := "/var/kernveil/recovery"
	trustRootDir := "/var/kernveil/trust-roots"

	hc := HostContext{
		HomeDir:  "/home/alice",
		Username: "alice",
		UID:      "1000",
		AuditDir: "/var/kernveil/audit",
		StateDir: "/var/kernveil/state",
	}.WithRecoveryStores(snapDir, recDir).WithTrustRootStore(trustRootDir)

	if err := ValidateHostContext(validProfile(t), hc); err != nil {
		t.Fatalf("clean profile should pass host context: %v", err)
	}

	assertProtectedReject := func(name string, p Profile, field string) {
		t.Helper()
		err := ValidateHostContext(p, hc)
		if err == nil {
			t.Fatalf("%s: expected protected-path rejection, got nil", name)
		}
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Field != field || !strings.Contains(ve.Message, "protected") {
			t.Fatalf("%s: expected ValidationError(%s, protected...), got %v", name, field, err)
		}
	}

	profReadSnap := validProfile(t)
	profReadSnap.ReadRoots = append([]string{}, profReadSnap.ReadRoots...)
	profReadSnap.ReadRoots = append(profReadSnap.ReadRoots, snapDir)
	assertProtectedReject("read snapshot dir", profReadSnap, "read_roots")

	profWriteRec := validProfile(t)
	profWriteRec.WriteRoots = append([]string{}, profWriteRec.WriteRoots...)
	profWriteRec.WriteRoots = append(profWriteRec.WriteRoots, recDir)
	assertProtectedReject("write recovery dir", profWriteRec, "write_roots")

	profReadTrustRoot := validProfile(t)
	profReadTrustRoot.ReadRoots = append([]string{}, profReadTrustRoot.ReadRoots...)
	profReadTrustRoot.ReadRoots = append(profReadTrustRoot.ReadRoots, trustRootDir)
	assertProtectedReject("read trust-root dir", profReadTrustRoot, "read_roots")

	profWriteTrustRoot := validProfile(t)
	profWriteTrustRoot.WriteRoots = append([]string{}, profWriteTrustRoot.WriteRoots...)
	profWriteTrustRoot.WriteRoots = append(profWriteTrustRoot.WriteRoots, trustRootDir)
	assertProtectedReject("write trust-root dir", profWriteTrustRoot, "write_roots")
}
