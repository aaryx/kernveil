package sandbox

import (
	"encoding/json"
	"testing"
)

// FuzzProfileDecode asserts the two properties the strict profile parser must never violate:
// arbitrary bytes never panic, and anything that decodes, validates and re-encodes must keep a
// stable canonical digest. A digest that changes across a round trip would silently invalidate
// the authorization recorded in the audit journal.
func FuzzProfileDecode(f *testing.F) {
	seeds := []string{
		`{}`,
		`{"schema_version":1}`,
		`{"schema_version":1,"schema_version":1}`,
		`{"mode":"CONFINED"}`,
		`{"mode":"con","schema_version":1}`,
		`{"schema_version":1,"mode":"CONFINED","read_roots":["/"]}`,
		`{"schema_version":1,"mode":"CONFINED","write_roots":["/"]}`,
		`{"schema_version":1,"mode":"CONFINED","allowed_executables":[]}`,
		`{"schema_version":2,"mode":"CONFINED"}`,
		`null`,
		`[]`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Decode(data)
		if err != nil {
			return
		}
		if err := p.Validate(); err != nil {
			return
		}
		digest := p.Digest()
		if digest == "" {
			t.Fatal("validated profile produced an empty digest")
		}
		encoded, err := EncodeProfile(p)
		if err != nil {
			t.Fatalf("encode after successful decode failed: %v", err)
		}
		again, err := Decode(encoded)
		if err != nil {
			t.Fatalf("re-decode of canonical encoding failed: %v", err)
		}
		if got := again.Digest(); got != digest {
			t.Fatalf("digest changed across canonical round trip: %s != %s", got, digest)
		}
	})
}

func FuzzValidateHostContext(f *testing.F) {
	f.Add("/home/alice", "/var/audit", "/var/state", "/srv/ws", "/srv/ws/out")
	f.Add("/root", "/srv/ws/audit", "/srv/ws", "/home/alice", "/var/audit")

	f.Fuzz(func(t *testing.T, home, auditDir, stateDir, readRoot, writeRoot string) {
		p := Profile{
			SchemaVersion:      ProfileSchemaVersion,
			Name:               "fuzz-hc",
			Mode:               ModeConfined,
			WorkDir:            readRoot,
			ReadRoots:          []string{readRoot},
			WriteRoots:         []string{writeRoot},
			ExecRoots:          []string{"/bin"},
			AllowedExecutables: []string{"/bin/sh"},
			EnvAllowlist:       []string{"PATH"},
			Network:            NetworkDisabled,
			TimeoutSeconds:     30,
			RequiredControls:   MandatoryControls(),
		}
		p.normalize()
		hc := HostContext{
			HomeDir:  home,
			AuditDir: auditDir,
			StateDir: stateDir,
		}
		_ = ValidateHostContext(p, hc)
	})
}

func FuzzDecodeSessionRecord(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"session_id":"kvs-0001"}`))
	f.Add([]byte(`{"session_id":"../escape"}`))
	f.Add([]byte(`null`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		var rec SessionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return
		}
		_ = validSessionID(rec.SessionID)
	})
}
