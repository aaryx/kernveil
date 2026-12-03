package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProfileStructuralHardening_SegmentsAndProtectedPaths(t *testing.T) {
	base := validProfile(t)
	cases := []struct {
		name   string
		mutate func(*Profile)
		field  string
	}{
		{
			name:   "nested ssh subdir in read_roots",
			mutate: func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/home/alice/.ssh/keys") },
			field:  "read_roots",
		},
		{
			name:   "credential file in read_files",
			mutate: func(p *Profile) { p.ReadFiles = []string{"/home/alice/.aws/credentials"} },
			field:  "read_files",
		},
		{
			name:   "credential file in write_files",
			mutate: func(p *Profile) { p.WriteFiles = []string{"/home/alice/.npmrc"} },
			field:  "write_files",
		},
		{
			name:   "credential root in exec_roots",
			mutate: func(p *Profile) { p.ExecRoots = append(p.ExecRoots, "/home/alice/.gnupg") },
			field:  "exec_roots",
		},
		{
			name:   "root home in read_roots",
			mutate: func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/root/.local") },
			field:  "read_roots",
		},
		{
			name:   "wholesale proc in read_roots",
			mutate: func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/proc") },
			field:  "read_roots",
		},
		{
			name:   "sys write_roots",
			mutate: func(p *Profile) { p.WriteRoots = append(p.WriteRoots, "/sys/fs") },
			field:  "write_roots",
		},
		{
			name:   "write_files inside exec_roots",
			mutate: func(p *Profile) { p.WriteFiles = []string{"/bin/sh"} },
			field:  "write_files",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.ReadRoots = append([]string{}, base.ReadRoots...)
			p.WriteRoots = append([]string{}, base.WriteRoots...)
			p.ExecRoots = append([]string{}, base.ExecRoots...)
			p.AllowedExecutables = append([]string{}, base.AllowedExecutables...)
			p.EnvAllowlist = append([]string{}, base.EnvAllowlist...)
			p.RequiredControls = append([]string{}, base.RequiredControls...)
			tc.mutate(&p)
			err := p.Validate()
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Field != tc.field {
				t.Fatalf("expected ValidationError(%s), got %v", tc.field, err)
			}
		})
	}
}

func TestValidateHostContext_ManualAndGeneratedProfiles(t *testing.T) {
	base := validProfile(t)
	hc := HostContext{
		HomeDir:       "/home/alice",
		Username:      "alice",
		UID:           "1000",
		AuditDir:      "/var/kernveil/audit",
		StateDir:      "/var/kernveil/sessions",
		IdentityDir:   "/var/kernveil/identity",
		ApprovalDir:   "/var/kernveil/approvals",
		PolicyDirs:    []string{"/etc/kernveil"},
		TrustDirs:     []string{"/var/kernveil/trust"},
		ArtifactDirs:  []string{"/var/kernveil/artifacts"},
		ProtectedDirs: []string{"/var/kernveil/protected"},
	}

	if err := ValidateHostContext(base, hc); err != nil {
		t.Fatalf("clean profile should pass host context: %v", err)
	}

	// Read-only artifact store IS permitted (used by confined offline installers).
	withArtifactRead := base
	withArtifactRead.ReadRoots = append([]string{}, base.ReadRoots...)
	withArtifactRead.ReadRoots = append(withArtifactRead.ReadRoots, "/var/kernveil/artifacts")
	if err := ValidateHostContext(withArtifactRead, hc); err != nil {
		t.Fatalf("read-only artifact store should be allowed: %v", err)
	}

	// Writing into artifact store must be rejected.
	withArtifactWrite := base
	withArtifactWrite.WriteRoots = append([]string{}, base.WriteRoots...)
	withArtifactWrite.WriteRoots = append(withArtifactWrite.WriteRoots, "/var/kernveil/artifacts")
	if err := ValidateHostContext(withArtifactWrite, hc); err == nil {
		t.Fatal("expected rejection when write_roots overlaps artifact store")
	}

	badCases := []struct {
		name   string
		mutate func(*Profile)
	}{
		{"manual home read_roots", func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/home/alice") }},
		{"manual home work_dir", func(p *Profile) { p.WorkDir = "/home/alice"; p.ReadRoots = []string{"/home/alice"} }},
		{"manual audit read_roots", func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/var/kernveil/audit") }},
		{"manual state read_roots parent", func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/var/kernveil") }},
		{"manual policy read_files", func(p *Profile) { p.ReadFiles = []string{"/etc/kernveil/kernveil.json"} }},
		{"manual trust write_roots", func(p *Profile) { p.WriteRoots = append(p.WriteRoots, "/var/kernveil/trust") }},
		{"manual identity read_roots", func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/var/kernveil/identity") }},
		{"manual identity write_roots", func(p *Profile) { p.WriteRoots = append(p.WriteRoots, "/var/kernveil/identity") }},
		{"manual approval read_files", func(p *Profile) { p.ReadFiles = []string{"/var/kernveil/approvals/revocations.json"} }},
		{"manual approval write_roots", func(p *Profile) { p.WriteRoots = append(p.WriteRoots, "/var/kernveil/approvals") }},
		{"manual protected read_roots", func(p *Profile) { p.ReadRoots = append(p.ReadRoots, "/var/kernveil/protected") }},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.ReadRoots = append([]string{}, base.ReadRoots...)
			p.WriteRoots = append([]string{}, base.WriteRoots...)
			p.ExecRoots = append([]string{}, base.ExecRoots...)
			p.AllowedExecutables = append([]string{}, base.AllowedExecutables...)
			p.EnvAllowlist = append([]string{}, base.EnvAllowlist...)
			p.RequiredControls = append([]string{}, base.RequiredControls...)
			tc.mutate(&p)
			if err := ValidateHostContext(p, hc); err == nil {
				t.Fatalf("expected HostContext rejection for %s", tc.name)
			}
		})
	}
}

func TestResolveHostContext_UsesTrustedOSIdentity(t *testing.T) {
	tmp := t.TempDir()
	hc := ResolveHostContext(filepath.Join(tmp, "audit", "audit.jsonl"), filepath.Join(tmp, "state"), nil, nil, nil, nil)
	if hc.AuditDir == "" || hc.StateDir == "" {
		t.Fatalf("expected non-empty normalized AuditDir and StateDir: %+v", hc)
	}
	if hc.HomeDir == "" {
		t.Log("host HomeDir empty in this environment")
	}
}

func TestProfileAuthorizesExecutableAndPortableStartConfined(t *testing.T) {
	p := validProfile(t)
	if !p.AuthorizesExecutable("/bin/sh") {
		t.Fatal("expected /bin/sh to be authorized")
	}
	if p.AuthorizesExecutable("/bin/bash") {
		t.Fatal("did not expect unlisted /bin/bash to be authorized")
	}

	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"schema_version":1`) {
		t.Fatalf("unexpected profile JSON: %s", raw)
	}

	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		proc, res, err := StartConfined(context.Background(), Request{
			Profile:     p,
			Executable:  "/bin/sh",
			AuditPath:   filepath.Join(t.TempDir(), "audit.jsonl"),
			StateDir:    filepath.Join(t.TempDir(), "state"),
			HostContext: &HostContext{HomeDir: "/home/nonexistent-test"},
		})
		if err == nil || proc != nil {
			t.Fatalf("expected fail-closed refusal off linux/amd64, got proc=%v err=%v", proc, err)
		}
		var uerr *UnsupportedError
		if !errors.As(err, &uerr) {
			t.Fatalf("expected UnsupportedError, got %T: %v", err, err)
		}
		if res.ReasonCode != ReasonUnsupportedPlatform || res.Confined {
			t.Fatalf("unexpected non-linux result: %+v", res)
		}
	}
}
