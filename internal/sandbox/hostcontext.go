package sandbox

import (
	"os"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// HostContext captures trusted supervisor-side administrative context used to validate
// both generated and manually authored profiles without letting ambient workload variables
// alter deterministic structural profile rules.
type HostContext struct {
	HomeDir       string
	Username      string
	UID           string
	AuditDir      string
	StateDir      string
	IdentityDir   string
	ApprovalDir   string
	SnapshotDir   string
	RecoveryDir   string
	TrustRootDir  string
	PolicyDirs    []string
	TrustDirs     []string
	ArtifactDirs  []string
	ProtectedDirs []string
}

// WithAuthStores attaches keyring/session identity and approval storage roots to HostContext.
func (h HostContext) WithAuthStores(identityDir, approvalDir string) HostContext {
	h.IdentityDir = normalizeProtectedDir(identityDir)
	h.ApprovalDir = normalizeProtectedDir(approvalDir)
	return h
}

// WithRecoveryStores attaches snapshot and recovery control storage roots to HostContext.
func (h HostContext) WithRecoveryStores(snapshotDir, recoveryDir string) HostContext {
	h.SnapshotDir = normalizeProtectedDir(snapshotDir)
	h.RecoveryDir = normalizeProtectedDir(recoveryDir)
	return h
}

// WithTrustRootStore attaches a provenance trust-root store directory to HostContext
// so confined child processes can neither read nor modify trust-root metadata.
func (h HostContext) WithTrustRootStore(trustRootDir string) HostContext {
	h.TrustRootDir = normalizeProtectedDir(trustRootDir)
	return h
}

// ResolveHostContext constructs a HostContext from the host operating system's trusted user
// record and explicit supervisor control/evidence paths.
func ResolveHostContext(auditPath, stateDir string, policyDirs, trustDirs, artifactDirs, protectedDirs []string) HostContext {
	hc := HostContext{
		AuditDir:      normalizeProtectedDir(dirIfFile(auditPath)),
		StateDir:      normalizeProtectedDir(stateDir),
		PolicyDirs:    normalizeProtectedList(policyDirs),
		TrustDirs:     normalizeProtectedList(trustDirs),
		ArtifactDirs:  normalizeProtectedList(artifactDirs),
		ProtectedDirs: normalizeProtectedList(protectedDirs),
	}
	if u, err := user.Current(); err == nil && u != nil {
		hc.Username = u.Username
		hc.UID = u.Uid
		if u.HomeDir != "" && u.HomeDir != "/" {
			hc.HomeDir = normalizeProtectedDir(u.HomeDir)
		}
	}
	if hc.HomeDir == "" {
		if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/" {
			hc.HomeDir = normalizeProtectedDir(h)
		}
	}
	return hc
}

func dirIfFile(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Dir(p)
}

func normalizeProtectedDir(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	// Preserve POSIX-rooted Linux sandbox paths on Windows without prepending a Windows drive letter.
	if runtime.GOOS == "windows" && strings.HasPrefix(p, "/") && filepath.VolumeName(p) == "" {
		return path.Clean(p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return filepath.Clean(p)
}

func normalizeProtectedList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		if n := normalizeProtectedDir(p); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// ValidateHostContext applies supervisor-side administrative validation to any profile
// (generated, imported, modified, or persisted) before launch.
func ValidateHostContext(p Profile, h HostContext) error {
	if err := p.Validate(); err != nil {
		return err
	}
	home := normalizeProtectedDir(h.HomeDir)
	if home != "" && home != "/" && home != "." {
		for _, pair := range []struct {
			field string
			vals  []string
		}{
			{"work_dir", []string{p.WorkDir}},
			{"read_roots", p.ReadRoots},
			{"write_roots", p.WriteRoots},
			{"exec_roots", p.ExecRoots},
		} {
			for _, v := range pair.vals {
				if samePath(v, home) {
					return invalid(pair.field, "%q is the host home directory and may not be granted directly", v)
				}
			}
		}
	}

	// Write access must NEVER overlap any protected control, audit, trust, trust-root, policy, identity, approval, snapshot, recovery, or store path.
	allWriteProtected := make([]string, 0, 7+len(h.PolicyDirs)+len(h.TrustDirs)+len(h.ArtifactDirs)+len(h.ProtectedDirs))
	for _, single := range []string{h.AuditDir, h.StateDir, h.IdentityDir, h.ApprovalDir, h.SnapshotDir, h.RecoveryDir, h.TrustRootDir} {
		if single != "" {
			allWriteProtected = append(allWriteProtected, single)
		}
	}
	allWriteProtected = append(allWriteProtected, h.PolicyDirs...)
	allWriteProtected = append(allWriteProtected, h.TrustDirs...)
	allWriteProtected = append(allWriteProtected, h.ArtifactDirs...)
	allWriteProtected = append(allWriteProtected, h.ProtectedDirs...)
	if err := p.ViolatesProtectedPath(allWriteProtected); err != nil {
		return err
	}

	// Read access must never grant KERNVEIL's own audit, session state, identity/keyring,
	// approval, snapshot, recovery, trust-root, policy, trust, or explicitly protected stores.
	// ArtifactDirs are intentionally excluded here so confined offline installers may mount a
	// verified store read-only while still forbidden from modifying it.
	readProtected := make([]string, 0, 7+len(h.PolicyDirs)+len(h.TrustDirs)+len(h.ProtectedDirs))
	for _, single := range []string{h.AuditDir, h.StateDir, h.IdentityDir, h.ApprovalDir, h.SnapshotDir, h.RecoveryDir, h.TrustRootDir} {
		if single != "" {
			readProtected = append(readProtected, single)
		}
	}
	readProtected = append(readProtected, h.PolicyDirs...)
	readProtected = append(readProtected, h.TrustDirs...)
	readProtected = append(readProtected, h.ProtectedDirs...)

	for _, prot := range readProtected {
		if prot == "" {
			continue
		}
		for _, r := range p.ReadRoots {
			if pathsOverlap(r, prot) {
				return invalid("read_roots", "%q overlaps protected KERNVEIL path %q", r, prot)
			}
		}
		for _, f := range p.ReadFiles {
			if underAny(f, []string{prot}) {
				return invalid("read_files", "%q reads inside protected KERNVEIL path %q", f, prot)
			}
		}
	}
	return nil
}

func pathsOverlap(a, b string) bool {
	ac := comparablePath(a)
	bc := comparablePath(b)
	sep := string(filepath.Separator)
	aTrim := strings.TrimSuffix(ac, sep)
	bTrim := strings.TrimSuffix(bc, sep)
	if ac == bc {
		return true
	}
	return strings.HasPrefix(ac, bTrim+sep) || strings.HasPrefix(bc, aTrim+sep)
}
