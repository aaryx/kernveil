// Package sandbox implements KERNVEIL's CONFINED execution mode: a strict, typed sandbox
// profile model, real Linux kernel enforcement (Landlock, namespaces, seccomp, rlimits),
// supervisor attestation of the established boundary, and durable session records.
//
// Trust model: the profile and its validation, the supervisor, and the stage-2 launcher are
// trusted. The workload is untrusted. Kernel enforcement is provided by the Linux kernel; this
// package never treats lexical path validation as confinement.
package sandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	// ProfileSchemaVersion is the only accepted sandbox profile schema.
	ProfileSchemaVersion = 1
	// ModeConfined is the only operating mode a sandbox profile may request.
	ModeConfined = "CONFINED"
	// NetworkDisabled is the only network mode in schema 1.
	NetworkDisabled = "disabled"

	// MaxProfileBytes bounds profile input before any parsing.
	MaxProfileBytes = 64 * 1024
	// MaxTimeoutSeconds bounds a confined session lifetime.
	MaxTimeoutSeconds = 24 * 60 * 60
	// MaxOutputBytesLimit bounds captured output per stream.
	MaxOutputBytesLimit = 64 * 1024 * 1024
)

// Mandatory control identifiers. A CONFINED profile must require all of them: partially
// confined profiles are refused rather than silently downgraded.
const (
	ControlLandlockFS      = "landlock_fs"
	ControlNetworkNS       = "network_namespace"
	ControlPIDNS           = "pid_namespace"
	ControlMountNS         = "mount_namespace"
	ControlIPCNS           = "ipc_namespace"
	ControlUTSNS           = "uts_namespace"
	ControlUserNS          = "user_namespace"
	ControlNoNewPrivs      = "no_new_privs"
	ControlSeccompFilter   = "seccomp_filter"
	ControlRlimits         = "rlimits"
	ControlCapabilityDrop  = "capability_drop"
	ControlEnvironmentPol  = "environment_allowlist"
	ControlPreDispatchAudt = "pre_dispatch_audit"
)

var mandatoryControls = []string{
	ControlLandlockFS, ControlNetworkNS, ControlPIDNS, ControlMountNS, ControlIPCNS,
	ControlUTSNS, ControlUserNS, ControlNoNewPrivs, ControlSeccompFilter, ControlRlimits,
	ControlCapabilityDrop, ControlEnvironmentPol, ControlPreDispatchAudt,
}

// MandatoryControls returns the control set every CONFINED profile must require.
func MandatoryControls() []string {
	out := make([]string, len(mandatoryControls))
	copy(out, mandatoryControls)
	return out
}

// Limits describes resource bounds. Zero means "not configured". Every non-cgroup limit is
// enforced per-process with RLIMIT_*; optional Cgroup* fields enforce aggregate cgroup v2
// subtree governance across the confined workload and all forked descendants, failing closed
// when delegated cgroup v2 controllers are unavailable.
type Limits struct {
	MaxAddressSpaceMB int    `json:"max_address_space_mb,omitempty"`
	MaxProcesses      int    `json:"max_processes,omitempty"`
	MaxOpenFiles      int    `json:"max_open_files,omitempty"`
	MaxFileSizeMB     int    `json:"max_file_size_mb,omitempty"`
	MaxCPUSeconds     int    `json:"max_cpu_seconds,omitempty"`
	CgroupMemoryMaxMB int    `json:"cgroup_memory_max_mb,omitempty"`
	CgroupPIDsMax     int    `json:"cgroup_pids_max,omitempty"`
	CgroupCPUQuotaPct int    `json:"cgroup_cpu_quota_pct,omitempty"`
	RequireCgroupV2   bool   `json:"require_cgroup_v2,omitempty"`
	CgroupParentPath  string `json:"cgroup_parent_path,omitempty"`
}

// HasCgroupPolicy reports whether aggregate cgroup v2 enforcement is requested.
func (l Limits) HasCgroupPolicy() bool {
	return l.RequireCgroupV2 || l.CgroupMemoryMaxMB > 0 || l.CgroupPIDsMax > 0 || l.CgroupCPUQuotaPct > 0 || strings.TrimSpace(l.CgroupParentPath) != ""
}

// Profile is a strict sandbox profile. Unknown members are rejected so a typo can never
// silently widen a boundary.
type Profile struct {
	SchemaVersion int    `json:"schema_version"`
	Name          string `json:"name"`
	Mode          string `json:"mode"`
	Description   string `json:"description,omitempty"`

	// WorkDir is the approved working directory (must be inside a read root).
	WorkDir string `json:"work_dir"`
	// TmpDir is the dedicated temporary directory exported as TMPDIR. It must be inside a
	// writable root; the supervisor creates it when missing.
	TmpDir string `json:"tmp_dir,omitempty"`

	// ReadRoots are directories the workload may read (never execute from, unless also listed
	// in ExecRoots). WriteRoots are directories the workload may modify; execution from a
	// writable root is never granted.
	ReadRoots  []string `json:"read_roots"`
	WriteRoots []string `json:"write_roots,omitempty"`
	// ReadFiles / WriteFiles grant access to individual files (device nodes such as
	// /dev/null and /dev/urandom must be granted explicitly).
	ReadFiles  []string `json:"read_files,omitempty"`
	WriteFiles []string `json:"write_files,omitempty"`
	// ExecRoots are directories from which execution is permitted.
	ExecRoots []string `json:"exec_roots,omitempty"`
	// AllowedExecutables are exact, absolute executable paths authorized for launch.
	AllowedExecutables []string `json:"allowed_executables"`

	// EnvAllowlist names host environment variables that may be inherited. Everything else is
	// dropped. EnvFixed supplies non-secret fixed values.
	EnvAllowlist []string          `json:"env_allowlist"`
	EnvFixed     map[string]string `json:"env_fixed,omitempty"`

	Network        string `json:"network"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	MaxOutputBytes int64  `json:"max_output_bytes,omitempty"`

	Limits           Limits   `json:"limits"`
	RequiredControls []string `json:"required_controls"`
}

// ValidationError describes a rejected profile.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("sandbox profile invalid (%s): %s", e.Field, e.Message)
}

func invalid(field, format string, args ...any) error {
	return &ValidationError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// Decode parses and validates a sandbox profile with strict bounds, unknown-member rejection,
// duplicate-key rejection and trailing-token rejection.
func Decode(data []byte) (Profile, error) {
	if len(data) == 0 {
		return Profile{}, errors.New("sandbox profile is empty")
	}
	if len(data) > MaxProfileBytes {
		return Profile{}, fmt.Errorf("sandbox profile exceeds %d bytes", MaxProfileBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Profile{}, fmt.Errorf("sandbox profile: %w", err)
	}
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("decode sandbox profile: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return Profile{}, err
	}
	p.normalize()
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("sandbox profile has trailing data")
	}
	return nil
}

// rejectDuplicateKeys walks the JSON token stream and rejects duplicate object members.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		keys  map[string]struct{}
		isObj bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &frame{keys: map[string]struct{}{}, isObj: true})
			case '[':
				stack = append(stack, &frame{isObj: false})
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("unbalanced JSON delimiters")
				}
				stack = stack[:len(stack)-1]
			}
		case string:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if top.isObj {
					// A string at object level is a key only when a value has not just been read.
					if _, seen := top.keys[t]; seen {
						return fmt.Errorf("duplicate key %q", t)
					}
					top.keys[t] = struct{}{}
				}
			}
		}
	}
}

func (p *Profile) normalize() {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	p.Mode = strings.ToUpper(strings.TrimSpace(p.Mode))
	p.Network = strings.ToLower(strings.TrimSpace(p.Network))
	p.WorkDir = cleanPath(p.WorkDir)
	p.TmpDir = cleanPath(p.TmpDir)
	p.ReadRoots = cleanPaths(p.ReadRoots)
	p.WriteRoots = cleanPaths(p.WriteRoots)
	p.ReadFiles = cleanPaths(p.ReadFiles)
	p.WriteFiles = cleanPaths(p.WriteFiles)
	p.ExecRoots = cleanPaths(p.ExecRoots)
	p.AllowedExecutables = cleanPaths(p.AllowedExecutables)
	for i, e := range p.EnvAllowlist {
		p.EnvAllowlist[i] = strings.ToUpper(strings.TrimSpace(e))
	}
	sort.Strings(p.EnvAllowlist)
	p.RequiredControls = normalizeControls(p.RequiredControls)
}

func cleanPath(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return path.Clean(s)
}

func cleanPaths(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = cleanPath(s)
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return dedupeSorted(out)
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func normalizeControls(in []string) []string {
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return dedupeSorted(out)
}

var dangerousEnv = map[string]struct{}{
	"LD_PRELOAD": {}, "LD_LIBRARY_PATH": {}, "LD_AUDIT": {}, "LD_DEBUG": {}, "LD_PRELOAD_PATH": {},
	"DYLD_INSERT_LIBRARIES": {}, "DYLD_LIBRARY_PATH": {}, "DYLD_FRAMEWORK_PATH": {},
	"PYTHONPATH": {}, "PYTHONSTARTUP": {}, "PYTHONHOME": {}, "PYTHONUSERBASE": {}, "PYTHONINSPECT": {}, "PYTHONBREAKPOINT": {}, "PYTHONWARNINGS": {},
	"NODE_OPTIONS": {}, "NODE_PATH": {}, "NODE_EXTRA_CA_CERTS": {},
	"PIP_CONFIG_FILE": {}, "PIP_INDEX_URL": {}, "PIP_EXTRA_INDEX_URL": {}, "PIP_FIND_LINKS": {}, "PIP_TRUSTED_HOST": {},
	"NPM_CONFIG_SCRIPT_SHELL": {}, "NPM_CONFIG_IGNORE_SCRIPTS": {}, "NPM_CONFIG_REGISTRY": {}, "NPM_CONFIG_USERCONFIG": {}, "NPM_CONFIG_GLOBALCONFIG": {},
	"BASH_ENV": {}, "ENV": {}, "ZDOTDIR": {}, "IFS": {}, "PROMPT_COMMAND": {}, "CDPATH": {}, "MAIL": {}, "MAILPATH": {}, "HOSTALIASES": {},
	"GCONV_PATH": {}, "WSL_INTEROP": {}, "WSL_DISTRO_NAME": {}, "WSLENV": {},
	"PERL5LIB": {}, "RUBYOPT": {}, "JAVA_TOOL_OPTIONS": {},
}

// credentialRootNames are directory names that hold credentials. Granting one of them wholesale is
// refused by validation. The check is deliberately path-shape based and identity-free: stage 2 runs
// with the profile's pinned HOME, so resolving "the user's home" there would make validation depend
// on the environment being confined. Refusing the home directory itself happens in the generator
// (builtin.go), which runs in the supervisor where the real home is known.
var credentialRootNames = map[string]struct{}{
	".ssh": {}, ".aws": {}, ".gnupg": {}, ".kube": {}, ".docker": {},
	".config": {}, ".password-store": {}, ".npmrc": {}, ".netrc": {}, ".git-credentials": {},
}

// rejectsSensitiveRoot reports whether any path segment is a credential directory or /root,
// so manual profiles cannot grant subdirectories or individual files inside credential stores.
func rejectsSensitiveRoot(root string) bool {
	cleaned := strings.TrimSuffix(filepath.ToSlash(root), "/")
	if cleaned == "/root" || strings.HasPrefix(cleaned, "/root/") {
		return true
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == "" {
			continue
		}
		if _, bad := credentialRootNames[seg]; bad {
			return true
		}
	}
	return false
}

func isWholesaleProcOrSys(p string) bool {
	cleaned := strings.TrimSuffix(filepath.ToSlash(p), "/")
	return cleaned == "/proc" || cleaned == "/sys"
}

// Validate enforces the deterministic, fail-closed profile contract.
func (p Profile) Validate() error {
	if p.SchemaVersion != ProfileSchemaVersion {
		return invalid("schema_version", "unsupported schema %d (want %d)", p.SchemaVersion, ProfileSchemaVersion)
	}
	if !validName(p.Name) {
		return invalid("name", "must match [a-z0-9][a-z0-9-]{0,63}")
	}
	if p.Mode != ModeConfined {
		return invalid("mode", "only %s is supported (got %q)", ModeConfined, p.Mode)
	}
	if p.Network != NetworkDisabled {
		return invalid("network", "only %q is supported in schema 1 (got %q)", NetworkDisabled, p.Network)
	}
	if err := requireAbsDir("work_dir", p.WorkDir); err != nil {
		return err
	}
	if rejectsSensitiveRoot(p.WorkDir) {
		return invalid("work_dir", "%q is inside a home root or credential directory", p.WorkDir)
	}
	if p.TmpDir != "" {
		if err := requireAbsDir("tmp_dir", p.TmpDir); err != nil {
			return err
		}
		if rejectsSensitiveRoot(p.TmpDir) {
			return invalid("tmp_dir", "%q is inside a home root or credential directory", p.TmpDir)
		}
		if !underAny(p.TmpDir, p.WriteRoots) {
			return invalid("tmp_dir", "%q must be inside a writable root", p.TmpDir)
		}
	}
	if len(p.ReadRoots) == 0 && len(p.ReadFiles) == 0 {
		return invalid("read_roots", "at least one readable root or file is required")
	}
	for _, r := range p.ReadRoots {
		if err := requireAbsDir("read_roots", r); err != nil {
			return err
		}
		if rejectsSensitiveRoot(r) {
			return invalid("read_roots", "%q is a home or credential directory and may not be granted wholesale", r)
		}
		if isWholesaleProcOrSys(r) {
			return invalid("read_roots", "%q exposes host kernel/process state wholesale", r)
		}
	}
	for _, r := range p.WriteRoots {
		if err := requireAbsDir("write_roots", r); err != nil {
			return err
		}
		if rejectsSensitiveRoot(r) {
			return invalid("write_roots", "%q is a home or credential directory and may not be granted wholesale", r)
		}
		if isWholesaleProcOrSys(r) || strings.HasPrefix(r, "/proc/") || strings.HasPrefix(r, "/sys/") {
			return invalid("write_roots", "%q grants write access to kernel virtual filesystem", r)
		}
	}
	for _, r := range p.ExecRoots {
		if err := requireAbsDir("exec_roots", r); err != nil {
			return err
		}
		if rejectsSensitiveRoot(r) {
			return invalid("exec_roots", "%q is a home or credential directory", r)
		}
	}
	for _, f := range p.ReadFiles {
		if err := requireAbsFile("read_files", f); err != nil {
			return err
		}
		if rejectsSensitiveRoot(f) {
			return invalid("read_files", "%q targets a home or credential path", f)
		}
	}
	for _, f := range p.WriteFiles {
		if err := requireAbsFile("write_files", f); err != nil {
			return err
		}
		if rejectsSensitiveRoot(f) {
			return invalid("write_files", "%q targets a home or credential path", f)
		}
		if strings.HasPrefix(f, "/proc/") || strings.HasPrefix(f, "/sys/") {
			return invalid("write_files", "%q writes to kernel virtual filesystem", f)
		}
		if underAny(f, p.ExecRoots) {
			return invalid("write_files", "%q is inside an exec root; executable trees may not be writable", f)
		}
	}
	if len(p.AllowedExecutables) == 0 {
		return invalid("allowed_executables", "at least one exact executable path is required")
	}
	for _, e := range p.AllowedExecutables {
		if err := requireAbsFile("allowed_executables", e); err != nil {
			return err
		}
		if len(p.ExecRoots) == 0 {
			return invalid("exec_roots", "an executable allowlist requires at least one exec root")
		}
		if !underAny(e, p.ExecRoots) {
			return invalid("allowed_executables", "%q is not inside any exec root", e)
		}
		if underAny(e, p.WriteRoots) {
			return invalid("allowed_executables", "%q is inside a writable root; writable roots are never executable", e)
		}
	}
	if !underAny(p.WorkDir, p.ReadRoots) && !underAny(p.WorkDir, p.WriteRoots) {
		return invalid("work_dir", "%q must be inside a read or write root", p.WorkDir)
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > MaxTimeoutSeconds {
		return invalid("timeout_seconds", "must be 1..%d", MaxTimeoutSeconds)
	}
	if p.MaxOutputBytes < 0 || p.MaxOutputBytes > MaxOutputBytesLimit {
		return invalid("max_output_bytes", "must be 0..%d", int64(MaxOutputBytesLimit))
	}
	if err := p.Limits.validate(); err != nil {
		return err
	}
	if len(p.EnvAllowlist) == 0 {
		return invalid("env_allowlist", "an explicit allowlist is mandatory (use an empty host environment, never the ambient one)")
	}
	for _, e := range p.EnvAllowlist {
		if e == "" || strings.ContainsAny(e, "= \t") {
			return invalid("env_allowlist", "invalid variable name %q", e)
		}
		if _, bad := dangerousEnv[e]; bad {
			return invalid("env_allowlist", "%s may not be inherited (loader/interpreter injection vector)", e)
		}
	}
	for k := range p.EnvFixed {
		if _, bad := dangerousEnv[strings.ToUpper(k)]; bad {
			return invalid("env_fixed", "%s may not be set (loader/interpreter injection vector)", k)
		}
		if strings.ContainsAny(k, "= \t") {
			return invalid("env_fixed", "invalid variable name %q", k)
		}
	}
	if err := validateControls(p.RequiredControls); err != nil {
		return err
	}
	return nil
}

func (l Limits) validate() error {
	if l.MaxAddressSpaceMB < 0 || l.MaxAddressSpaceMB > 1<<20 {
		return invalid("limits.max_address_space_mb", "must be 0..1048576")
	}
	if l.MaxProcesses < 0 || l.MaxProcesses > 1<<20 {
		return invalid("limits.max_processes", "must be 0..1048576")
	}
	if l.MaxOpenFiles < 0 || l.MaxOpenFiles > 1<<20 {
		return invalid("limits.max_open_files", "must be 0..1048576")
	}
	if l.MaxFileSizeMB < 0 || l.MaxFileSizeMB > 1<<20 {
		return invalid("limits.max_file_size_mb", "must be 0..1048576")
	}
	if l.MaxCPUSeconds < 0 || l.MaxCPUSeconds > MaxTimeoutSeconds {
		return invalid("limits.max_cpu_seconds", "must be 0..%d", MaxTimeoutSeconds)
	}
	if l.CgroupMemoryMaxMB < 0 || l.CgroupMemoryMaxMB > 1<<20 {
		return invalid("limits.cgroup_memory_max_mb", "must be 0..1048576")
	}
	if l.CgroupPIDsMax < 0 || l.CgroupPIDsMax > 1<<16 {
		return invalid("limits.cgroup_pids_max", "must be 0..65536")
	}
	if l.CgroupCPUQuotaPct < 0 || l.CgroupCPUQuotaPct > 1600 {
		return invalid("limits.cgroup_cpu_quota_pct", "must be 0..1600")
	}
	if strings.TrimSpace(l.CgroupParentPath) != "" {
		cp := cleanPath(l.CgroupParentPath)
		if !strings.HasPrefix(cp, "/sys/fs/cgroup") || strings.Contains(cp, "..") || strings.ContainsAny(cp, "\x00\n\r") {
			return invalid("limits.cgroup_parent_path", "must be a clean absolute path under /sys/fs/cgroup")
		}
	}
	return nil
}

func validateControls(controls []string) error {
	required := map[string]struct{}{}
	for _, c := range mandatoryControls {
		required[c] = struct{}{}
	}
	seen := map[string]struct{}{}
	for _, c := range controls {
		if _, ok := required[c]; !ok {
			return invalid("required_controls", "unknown or non-mandatory control %q", c)
		}
		seen[c] = struct{}{}
	}
	missing := make([]string, 0, len(mandatoryControls))
	for _, c := range mandatoryControls {
		if _, ok := seen[c]; !ok {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		return invalid("required_controls", "CONFINED requires every mandatory control; missing %s", strings.Join(missing, ", "))
	}
	return nil
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-' && i > 0 && i < len(s)-1:
		default:
			return false
		}
	}
	return true
}

// requireAbsDir rejects relative, unclean, root, and traversal-containing directory paths.
func requireAbsDir(field, p string) error {
	if p == "" {
		return invalid(field, "path is required")
	}
	if !strings.HasPrefix(p, "/") {
		return invalid(field, "%q must be absolute", p)
	}
	if p == "/" {
		return invalid(field, "\"/\" is too broad for a confined profile")
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\n\r") {
		return invalid(field, "%q contains traversal or control characters", p)
	}
	if path.Clean(p) != p {
		return invalid(field, "%q is not a clean path", p)
	}
	return nil
}

func requireAbsFile(field, p string) error {
	if p == "" {
		return invalid(field, "path is required")
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.Contains(p, "..") {
		return invalid(field, "%q must be an absolute clean path", p)
	}
	if p == "/" {
		return invalid(field, "\"/\" is not a file")
	}
	return nil
}

// underAny reports whether p is equal to or nested below one of roots.
func underAny(p string, roots []string) bool {
	pc := comparablePath(p)
	for _, r := range roots {
		if r == "" {
			continue
		}
		rc := comparablePath(r)
		sep := string(filepath.Separator)
		if pc == rc || strings.HasPrefix(pc, strings.TrimSuffix(rc, sep)+sep) {
			return true
		}
	}
	return false
}

// comparablePath normalizes a path for containment comparison. Windows path semantics (mixed
// separators, case-insensitive volumes) are handled here because profile generation is portable
// even though confinement itself is not implemented for that platform. Landlock is Linux-only, so
// no Linux path is ever rewritten by this function: separator and case handling are inert there.
func comparablePath(p string) string {
	c := filepath.Clean(filepath.FromSlash(p))
	if runtime.GOOS == "windows" {
		c = strings.ToLower(c)
	}
	return c
}

// cloneForDigest deep-copies the slice and map fields so canonicalization cannot mutate the
// caller's profile through shared backing arrays.
func (p Profile) cloneForDigest() Profile {
	out := p
	out.ReadRoots = append([]string{}, p.ReadRoots...)
	out.WriteRoots = append([]string{}, p.WriteRoots...)
	out.ReadFiles = append([]string{}, p.ReadFiles...)
	out.WriteFiles = append([]string{}, p.WriteFiles...)
	out.ExecRoots = append([]string{}, p.ExecRoots...)
	out.AllowedExecutables = append([]string{}, p.AllowedExecutables...)
	out.EnvAllowlist = append([]string{}, p.EnvAllowlist...)
	out.RequiredControls = append([]string{}, p.RequiredControls...)
	if p.EnvFixed != nil {
		out.EnvFixed = make(map[string]string, len(p.EnvFixed))
		for k, v := range p.EnvFixed {
			out.EnvFixed[k] = v
		}
	}
	return out
}

// Digest returns the canonical SHA-256 of the normalized profile, binding a session to the
// exact security configuration that produced it.
//
// The digest is computed over the canonical form, not over whatever normalization state the
// caller happens to hold: two profiles that differ only in list order, letter case of an
// enumerated field, or duplicate entries are the same security configuration and must produce
// the same digest. Without this, a decoded profile would not match the profile it was encoded
// from and every session binding would be unreliable.
func (p Profile) Digest() string {
	n := p.cloneForDigest()
	n.normalize()
	canon := struct {
		SchemaVersion      int               `json:"schema_version"`
		Name               string            `json:"name"`
		Mode               string            `json:"mode"`
		WorkDir            string            `json:"work_dir"`
		TmpDir             string            `json:"tmp_dir"`
		ReadRoots          []string          `json:"read_roots"`
		WriteRoots         []string          `json:"write_roots"`
		ReadFiles          []string          `json:"read_files"`
		WriteFiles         []string          `json:"write_files"`
		ExecRoots          []string          `json:"exec_roots"`
		AllowedExecutables []string          `json:"allowed_executables"`
		EnvAllowlist       []string          `json:"env_allowlist"`
		EnvFixed           map[string]string `json:"env_fixed"`
		Network            string            `json:"network"`
		TimeoutSeconds     int               `json:"timeout_seconds"`
		MaxOutputBytes     int64             `json:"max_output_bytes"`
		Limits             Limits            `json:"limits"`
		RequiredControls   []string          `json:"required_controls"`
	}{
		SchemaVersion: n.SchemaVersion, Name: n.Name, Mode: n.Mode, WorkDir: n.WorkDir,
		TmpDir: n.TmpDir, ReadRoots: n.ReadRoots, WriteRoots: n.WriteRoots,
		ReadFiles: n.ReadFiles, WriteFiles: n.WriteFiles, ExecRoots: n.ExecRoots,
		AllowedExecutables: n.AllowedExecutables, EnvAllowlist: n.EnvAllowlist,
		EnvFixed: n.EnvFixed, Network: n.Network, TimeoutSeconds: n.TimeoutSeconds,
		MaxOutputBytes: n.MaxOutputBytes, Limits: n.Limits, RequiredControls: n.RequiredControls,
	}
	b, err := json.Marshal(canon)
	if err != nil {
		// Struct marshal of these types cannot fail; keep a deterministic fallback.
		b = []byte(fmt.Sprintf("%#v", canon))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// AuthorizesExecutable reports whether exe is explicitly authorized by exact path.
func (p Profile) AuthorizesExecutable(exe string) bool {
	for _, e := range p.AllowedExecutables {
		if e == exe {
			return true
		}
	}
	return false
}

// Environment builds the confined workload environment: fixed values plus allowlisted host
// variables, with loader-injection variables always removed. It never returns the ambient
// environment implicitly.
func (p Profile) Environment(hostEnv []string) []string {
	allowed := make(map[string]struct{}, len(p.EnvAllowlist))
	for _, k := range p.EnvAllowlist {
		allowed[k] = struct{}{}
	}
	out := make([]string, 0, len(p.EnvFixed)+len(p.EnvAllowlist))
	fixed := make([]string, 0, len(p.EnvFixed))
	for k, v := range p.EnvFixed {
		fixed = append(fixed, k+"="+v)
	}
	sort.Strings(fixed)
	out = append(out, fixed...)
	fixedKeys := make(map[string]struct{}, len(p.EnvFixed))
	for k := range p.EnvFixed {
		fixedKeys[strings.ToUpper(k)] = struct{}{}
	}
	picked := make([]string, 0, len(p.EnvAllowlist))
	for _, kv := range hostEnv {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(kv[:eq])
		if _, ok := allowed[key]; !ok {
			continue
		}
		if _, bad := dangerousEnv[key]; bad {
			continue
		}
		// A fixed value always wins: the host must never override a policy-pinned variable
		// such as PATH, HOME or TMPDIR.
		if _, pinned := fixedKeys[key]; pinned {
			continue
		}
		picked = append(picked, kv)
	}
	sort.Strings(picked)
	out = append(out, picked...)
	return out
}

// ProtectedPaths lists directories a sandbox profile must never grant write access to.
// The launcher enforces this against the live audit journal and session state directory.
func (p Profile) ViolatesProtectedPath(protected []string) error {
	for _, w := range p.WriteRoots {
		for _, prot := range protected {
			if prot == "" {
				continue
			}
			if pathsOverlap(w, prot) {
				return invalid("write_roots", "%q overlaps protected state %q", w, prot)
			}
		}
	}
	for _, f := range p.WriteFiles {
		for _, prot := range protected {
			if underAny(f, []string{prot}) {
				return invalid("write_files", "%q is under protected state %q", f, prot)
			}
		}
	}
	return nil
}
