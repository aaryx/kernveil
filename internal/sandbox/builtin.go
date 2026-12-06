package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// systemReadRoots are the minimal runtime directories a dynamically linked workload needs.
// They are read-only and grant no execution beyond exec roots.
var systemReadRoots = []string{"/usr", "/bin", "/lib", "/lib64", "/sbin"}

// systemExecRoots are the only directories execution is granted from by default.
var systemExecRoots = []string{"/usr/bin", "/bin", "/usr/local/bin"}

// systemReadFiles are the device nodes and loader cache required for normal process startup.
var systemReadFiles = []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/etc/ld.so.cache"}

// StrictOfflineOptions configures generation of a strict offline profile.
type StrictOfflineOptions struct {
	Name       string
	Workspace  string
	Writable   []string
	Executable []string
	TmpSubdir  string
	Timeout    int
}

// NewStrictOffline builds a strict, network-disabled profile for one workspace.
//
// The generated profile is explicit: only the workspace is readable, only named subdirectories
// are writable, only the named executables may run, and the host home directory, credentials
// and KERNVEIL state are outside every granted root.
func NewStrictOffline(opts StrictOfflineOptions) (Profile, error) {
	if strings.TrimSpace(opts.Workspace) == "" {
		return Profile{}, fmt.Errorf("workspace is required")
	}
	ws, err := filepath.Abs(opts.Workspace)
	if err != nil {
		return Profile{}, fmt.Errorf("resolve workspace: %w", err)
	}
	ws, err = filepath.EvalSymlinks(ws)
	if err != nil {
		return Profile{}, fmt.Errorf("resolve workspace symlinks: %w", err)
	}
	info, err := os.Stat(ws)
	if err != nil {
		return Profile{}, fmt.Errorf("stat workspace: %w", err)
	}
	if !info.IsDir() {
		return Profile{}, fmt.Errorf("workspace %q is not a directory", ws)
	}
	if ws == "/" {
		return Profile{}, fmt.Errorf("workspace may not be the filesystem root")
	}

	name := opts.Name
	if name == "" {
		name = "strict-offline"
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 300
	}

	// The real home directory is known here (the generator runs in the supervisor), so it can be
	// refused as a workspace or writable root without making profile validation identity-dependent.
	home := ""
	if h, herr := os.UserHomeDir(); herr == nil && h != "" && h != "/" {
		home = h
	}
	if home != "" && samePath(ws, home) {
		return Profile{}, fmt.Errorf("workspace %q is the user's home directory; use a project directory instead", ws)
	}

	writeRoots := make([]string, 0, len(opts.Writable))
	for _, w := range opts.Writable {
		p := w
		if !filepath.IsAbs(p) {
			p = filepath.Join(ws, w)
		}
		p = resolvePathEvaluatingExisting(filepath.Clean(p))
		if !underAny(p, []string{ws}) && !samePath(p, ws) {
			return Profile{}, fmt.Errorf("writable root %q must be inside the workspace", w)
		}
		if home != "" && samePath(p, home) {
			return Profile{}, fmt.Errorf("writable root %q is the user's home directory; writable roots must be project directories", p)
		}
		writeRoots = append(writeRoots, p)
	}
	sort.Strings(writeRoots)

	exes := make([]string, 0, len(opts.Executable))
	var extraExecDirs []string
	for _, e := range opts.Executable {
		resolved, rerr := filepath.EvalSymlinks(e)
		if rerr != nil {
			return Profile{}, fmt.Errorf("resolve executable %q: %w", e, rerr)
		}
		if !underAny(resolved, systemExecRoots) && !underAny(resolved, []string{ws}) {
			return Profile{}, fmt.Errorf("executable %q resolves to %q, which is outside the permitted exec roots", e, resolved)
		}
		if !underAny(resolved, systemExecRoots) {
			if underAny(resolved, writeRoots) {
				return Profile{}, fmt.Errorf("executable %q resolves inside writable root; writable executables are forbidden", e)
			}
			extraExecDirs = append(extraExecDirs, filepath.Dir(resolved))
		}
		exes = append(exes, resolved)
	}
	sort.Strings(exes)

	// Only reference runtime paths that actually exist on this host: a Landlock rule for a
	// missing path fails closed at setup time, which would make a generated profile unusable.
	readRoots := []string{ws}
	for _, r := range systemReadRoots {
		if info, serr := os.Stat(r); serr == nil && info.IsDir() {
			readRoots = append(readRoots, r)
		}
	}
	execRoots := make([]string, 0, len(systemExecRoots)+len(extraExecDirs))
	for _, r := range systemExecRoots {
		if info, serr := os.Stat(r); serr == nil && info.IsDir() {
			execRoots = append(execRoots, r)
		}
	}
	execRoots = append(execRoots, extraExecDirs...)
	readFiles := make([]string, 0, len(systemReadFiles))
	for _, f := range systemReadFiles {
		if _, serr := os.Stat(f); serr == nil {
			readFiles = append(readFiles, f)
		}
	}
	writeFiles := []string{}
	if _, serr := os.Stat("/dev/null"); serr == nil {
		writeFiles = append(writeFiles, "/dev/null")
	}

	p := Profile{
		SchemaVersion:      ProfileSchemaVersion,
		Name:               name,
		Mode:               ModeConfined,
		Description:        "Strict offline profile: workspace-readable, explicit writable roots, network disabled, no host home/credentials.",
		WorkDir:            ws,
		ReadRoots:          readRoots,
		WriteRoots:         writeRoots,
		ReadFiles:          readFiles,
		WriteFiles:         writeFiles,
		ExecRoots:          execRoots,
		AllowedExecutables: exes,
		EnvAllowlist:       []string{"LANG", "LC_ALL", "TZ", "TERM"},
		EnvFixed: map[string]string{
			"PATH":              "/usr/local/bin:/usr/bin:/bin",
			"HOME":              ws,
			"TMPDIR":            defaultTmpDir(ws, writeRoots, opts.TmpSubdir),
			"KERNVEIL_CONFINED": "1",
		},
		Network:          NetworkDisabled,
		TimeoutSeconds:   timeout,
		MaxOutputBytes:   1 << 20,
		Limits:           Limits{MaxProcesses: 256, MaxOpenFiles: 1024, MaxFileSizeMB: 512, MaxCPUSeconds: timeout},
		RequiredControls: MandatoryControls(),
	}
	if p.EnvFixed["TMPDIR"] == "" {
		delete(p.EnvFixed, "TMPDIR")
	} else {
		p.TmpDir = p.EnvFixed["TMPDIR"]
	}
	p.ReadRoots = cleanPaths(p.ReadRoots)
	p.WriteRoots = cleanPaths(p.WriteRoots)
	p.ReadFiles = cleanPaths(p.ReadFiles)
	p.WriteFiles = cleanPaths(p.WriteFiles)
	p.ExecRoots = cleanPaths(p.ExecRoots)
	p.AllowedExecutables = cleanPaths(p.AllowedExecutables)
	p.RequiredControls = normalizeControls(p.RequiredControls)

	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

func defaultTmpDir(ws string, writeRoots []string, subdir string) string {
	name := subdir
	if name == "" {
		name = ".kernveil-tmp"
	}
	if len(writeRoots) == 0 {
		return ""
	}
	// A dedicated temporary directory inside the first writable root keeps TMPDIR off the host
	// /tmp, which is not readable or writable by this profile. Resolve symlinks consistently
	// with D-09-05 so an escaping symlinked TmpSubdir fails Validate() immediately.
	return resolvePathEvaluatingExisting(filepath.Join(writeRoots[0], name))
}

// EncodeProfile renders a profile as indented JSON for CLI generation.
func EncodeProfile(p Profile) ([]byte, error) {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// samePath compares two paths after platform-aware normalization.
func samePath(a, b string) bool {
	return comparablePath(a) == comparablePath(b)
}

func resolvePathEvaluatingExisting(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		return resolved
	}
	cur := p
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		if resolved, err := filepath.EvalSymlinks(parent); err == nil && resolved != "" {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
		cur = parent
	}
}
