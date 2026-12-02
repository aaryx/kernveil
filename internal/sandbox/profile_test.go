package sandbox

import (
	"encoding/json"
	"path"
	"strings"
	"testing"
)

// The sandbox profile model describes Linux paths, so tests use POSIX paths even when the suite
// runs on Windows. Filesystem-touching checks live in the Linux-only enforcement tests.
const (
	testWorkspace = "/srv/kernveil-ws"
	testWriteRoot = "/srv/kernveil-ws/out"
)

func validProfile(t testing.TB) Profile {
	t.Helper()
	dir := testWorkspace
	p := Profile{
		SchemaVersion:      ProfileSchemaVersion,
		Name:               "test-strict",
		Mode:               ModeConfined,
		WorkDir:            dir,
		ReadRoots:          []string{dir},
		WriteRoots:         []string{testWriteRoot},
		ExecRoots:          []string{"/bin"},
		AllowedExecutables: []string{"/bin/sh"},
		EnvAllowlist:       []string{"PATH", "LANG"},
		Network:            NetworkDisabled,
		TimeoutSeconds:     60,
		RequiredControls:   MandatoryControls(),
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("baseline profile should be valid: %v", err)
	}
	return p
}

func TestProfileDigestDeterministicAcrossEncodeDecode(t *testing.T) {
	p := validProfile(t)
	first := p.Digest()

	data, err := EncodeProfile(p)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoded, err := Decode(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	second := decoded.Digest()
	if first != second {
		t.Fatalf("digest changed across encode/decode:\n  before=%s\n  after =%s\njson=%s", first, second, data)
	}
	// A second round trip must be stable as well.
	data2, err := EncodeProfile(decoded)
	if err != nil {
		t.Fatal(err)
	}
	decoded2, err := Decode(data2)
	if err != nil {
		t.Fatal(err)
	}
	if decoded2.Digest() != first {
		t.Fatalf("digest not stable on second round trip")
	}
}

func TestProfileDigestDiffersOnSecurityChanges(t *testing.T) {
	base := validProfile(t)
	baseDigest := base.Digest()

	cases := map[string]func(*Profile){
		"extra read root":  func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/etc") },
		"extra write root": func(p *Profile) { p.WriteRoots = append(p.WriteRoots, p.WorkDir) },
		"extra executable": func(p *Profile) { p.AllowedExecutables = append(p.AllowedExecutables, "/bin/ls") },
		"extra env":        func(p *Profile) { p.EnvAllowlist = append(p.EnvAllowlist, "HOME") },
		"longer timeout":   func(p *Profile) { p.TimeoutSeconds = 120 },
		"added limit":      func(p *Profile) { p.Limits.MaxProcesses = 10 },
		"extra exec root":  func(p *Profile) { p.ExecRoots = append(p.ExecRoots, "/usr/bin") },
		"extra write file": func(p *Profile) { p.WriteFiles = []string{"/dev/null"} },
	}
	for name, mutate := range cases {
		p := base
		mutate(&p)
		if p.Digest() == baseDigest {
			t.Errorf("%s: security-relevant change did not change the profile digest", name)
		}
	}
}

func TestProfileRejectsUnknownAndDuplicateMembers(t *testing.T) {
	p := validProfile(t)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}

	var asMap map[string]any
	if err := json.Unmarshal(raw, &asMap); err != nil {
		t.Fatal(err)
	}
	asMap["allow_host_network"] = true
	unknown, _ := json.Marshal(asMap)
	if _, err := Decode(unknown); err == nil {
		t.Fatal("expected unknown member rejection")
	}

	dup := strings.Replace(string(raw), `"network":"disabled"`, `"network":"disabled","network":"disabled"`, 1)
	if _, err := Decode([]byte(dup)); err == nil {
		t.Fatal("expected duplicate key rejection")
	}

	trailing := append(append([]byte{}, raw...), []byte(`{"x":1}`)...)
	if _, err := Decode(trailing); err == nil {
		t.Fatal("expected trailing data rejection")
	}
}

func TestProfileRejectsPermissiveShapes(t *testing.T) {
	base := validProfile(t)
	cases := []struct {
		name   string
		mutate func(*Profile)
		field  string
	}{
		{"root read", func(p *Profile) { p.ReadRoots = []string{"/"} }, "read_roots"},
		{"credential read root", func(p *Profile) { p.ReadRoots = []string{"/home/user/.ssh"} }, "read_roots"},
		{"credential write root", func(p *Profile) {
			p.WriteRoots = []string{"/home/user/.aws"}
			p.TmpDir = ""
		}, "write_roots"},
		{"relative workdir", func(p *Profile) { p.WorkDir = "relative" }, "work_dir"},
		{"traversal", func(p *Profile) { p.ReadRoots = []string{p.WorkDir + "/../.."} }, "read_roots"},
		{"missing mode", func(p *Profile) { p.Mode = "GATEWAY" }, "mode"},
		{"network enabled", func(p *Profile) { p.Network = "enabled" }, "network"},
		{"empty env allowlist", func(p *Profile) { p.EnvAllowlist = nil }, "env_allowlist"},
		{"loader injection", func(p *Profile) { p.EnvAllowlist = []string{"LD_PRELOAD"} }, "env_allowlist"},
		{"missing control", func(p *Profile) { p.RequiredControls = []string{ControlLandlockFS} }, "required_controls"},
		{"unknown control", func(p *Profile) { p.RequiredControls = append(MandatoryControls(), "magic") }, "required_controls"},
		{"zero timeout", func(p *Profile) { p.TimeoutSeconds = 0 }, "timeout_seconds"},
		{"executable in writable", func(p *Profile) {
			p.AllowedExecutables = []string{p.WorkDir + "/out/x"}
		}, "allowed_executables"},
		{"executable outside exec roots", func(p *Profile) { p.AllowedExecutables = []string{"/usr/bin/env"} }, "allowed_executables"},
		{"no executable", func(p *Profile) { p.AllowedExecutables = nil }, "allowed_executables"},
		{"negative limit", func(p *Profile) { p.Limits.MaxProcesses = -1 }, "limits.max_processes"},
		{"tmpdir outside write roots", func(p *Profile) { p.TmpDir = "/tmp" }, "tmp_dir"},
	}
	for _, tc := range cases {
		p := base
		p.ReadRoots = append([]string{}, base.ReadRoots...)
		p.WriteRoots = append([]string{}, base.WriteRoots...)
		p.ExecRoots = append([]string{}, base.ExecRoots...)
		p.AllowedExecutables = append([]string{}, base.AllowedExecutables...)
		p.EnvAllowlist = append([]string{}, base.EnvAllowlist...)
		p.RequiredControls = normalizeControls(MandatoryControls())
		tc.mutate(&p)
		err := p.Validate()
		if err == nil {
			t.Errorf("%s: expected rejection, profile was accepted", tc.name)
			continue
		}
		var ve *ValidationError
		if !asValidation(err, &ve) {
			t.Errorf("%s: expected ValidationError, got %T: %v", tc.name, err, err)
			continue
		}
		if ve.Field != tc.field {
			t.Errorf("%s: rejected field %q, want %q (%v)", tc.name, ve.Field, tc.field, err)
		}
	}
}

func asValidation(err error, target **ValidationError) bool {
	ve, ok := err.(*ValidationError)
	if ok {
		*target = ve
	}
	return ok
}

func TestProfileEnvironmentNeverLeaksAmbientSecrets(t *testing.T) {
	p := validProfile(t)
	p.EnvAllowlist = []string{"PATH", "LANG", "AWS_SECRET_ACCESS_KEY"}
	p.EnvFixed = map[string]string{"PATH": "/usr/bin:/bin", "TMPDIR": p.WorkDir + "/out"}
	p.TmpDir = p.EnvFixed["TMPDIR"]

	host := []string{
		"PATH=/host/bin",
		"LANG=C.UTF-8",
		"AWS_SECRET_ACCESS_KEY=canary-secret",
		"SSH_AUTH_SOCK=/tmp/agent.sock",
		"LD_PRELOAD=/evil.so",
		"HOME=/home/user",
	}
	env := p.Environment(host)

	joined := strings.Join(env, "\n")
	for _, want := range []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "AWS_SECRET_ACCESS_KEY=canary-secret"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected %q in environment, got %v", want, env)
		}
	}
	// The fixed value wins for PATH, and unlisted host variables are dropped.
	if strings.Contains(joined, "PATH=/host/bin") {
		t.Error("host PATH leaked and overrode the fixed value")
	}
	for _, forbidden := range []string{"SSH_AUTH_SOCK", "HOME=/home/user", "LD_PRELOAD"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("unlisted/dangerous variable %q leaked into the workload environment", forbidden)
		}
	}
}

func TestProfileProtectedPathOverlapRejected(t *testing.T) {
	p := validProfile(t)
	auditDir := p.WorkDir + "/audit"
	if err := p.ViolatesProtectedPath([]string{auditDir}); err != nil {
		t.Fatalf("non-overlapping state should be accepted: %v", err)
	}
	p.WriteRoots = append(p.WriteRoots, auditDir)
	if err := p.ViolatesProtectedPath([]string{auditDir}); err == nil {
		t.Fatal("expected write root overlapping the audit directory to be rejected")
	}
	p.WriteRoots = []string{path.Dir(auditDir)}
	if err := p.ViolatesProtectedPath([]string{auditDir}); err == nil {
		t.Fatal("expected parent write root containing the audit directory to be rejected")
	}
}
