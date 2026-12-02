// Package depgraph parses supported lockfiles into a bounded dependency graph.
//
// Supported inputs are intentionally narrow:
//
//   - npm package-lock.json / npm-shrinkwrap.json, lockfileVersion 2 and 3
//     ("packages" map), of the format npm ci consumes.
//   - npm lockfileVersion 1 ("dependencies" tree), reconstructed read-only.
//   - Python requirements files using exact pins plus --hash entries
//     (pip --require-hashes style).
//
// A requirements file never proves a complete dependency closure: it has no edge
// information. Graphs parsed from it are always marked ClosureEstablished=false.
// KERNVEIL never resolves version ranges itself; unresolved or unsupported entries
// make the graph incomplete rather than being approximated.
package depgraph

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/pkgid"
)

// Source classifies how a node's artifact would be obtained.
type Source string

const (
	SourceRegistry        Source = "REGISTRY"
	SourceLocalArchive    Source = "LOCAL_ARCHIVE"
	SourceLocalDirectory  Source = "LOCAL_DIRECTORY"
	SourceGit             Source = "GIT"
	SourceDirectURL       Source = "DIRECT_URL"
	SourceWorkspace       Source = "WORKSPACE"
	SourceUnsupportedKind Source = "UNSUPPORTED"
)

// Node is one exact resolved dependency identity.
type Node struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	// Path is the lockfile location used for npm resolution ("" is the root project).
	Path             string            `json:"path,omitempty"`
	ResolvedURL      string            `json:"resolved_url,omitempty"`
	Integrity        string            `json:"integrity,omitempty"`
	Digests          map[string]string `json:"digests,omitempty"`
	Size             int64             `json:"size,omitempty"`
	Source           Source            `json:"source"`
	Dev              bool              `json:"dev,omitempty"`
	Optional         bool              `json:"optional,omitempty"`
	HasInstallScript bool              `json:"has_install_script,omitempty"`
	// Depth is the shortest distance from the root project.
	Depth int `json:"depth"`
}

// ID returns the stable node identity used by edges.
func (n Node) ID() string { return n.Ecosystem + "/" + n.Name + "@" + n.Version }

// Edge is a directed parent -> child relationship between node IDs.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Completeness records exactly what the parsed file establishes.
type Completeness struct {
	// ClosureEstablished means every dependency edge required by the root is present.
	ClosureEstablished bool `json:"closure_established"`
	// PinnedSet means every node is an exact version with an integrity digest.
	PinnedSet bool `json:"pinned_set"`
	// Reason is stable machine-readable evidence for a false ClosureEstablished.
	Reason string `json:"reason,omitempty"`
	// Missing details are bounded, human-readable gaps.
	Missing []string `json:"missing,omitempty"`
}

// Graph is a bounded, deterministic dependency graph.
type Graph struct {
	Ecosystem    string       `json:"ecosystem"`
	Format       string       `json:"format"`
	RootName     string       `json:"root_name,omitempty"`
	RootVersion  string       `json:"root_version,omitempty"`
	Roots        []string     `json:"roots"`
	Nodes        []Node       `json:"nodes"`
	Edges        []Edge       `json:"edges"`
	Cycles       int          `json:"cycles_detected"`
	MaxDepth     int          `json:"max_depth"`
	Completeness Completeness `json:"completeness"`
}

// Limits bound graph construction and traversal.
type Limits struct {
	MaxNodes   int
	MaxEdges   int
	MaxDepth   int
	MaxBytes   int64
	MaxMissing int
}

// DefaultLimits returns conservative production bounds.
func DefaultLimits() Limits {
	return Limits{MaxNodes: 5000, MaxEdges: 50000, MaxDepth: 64, MaxBytes: 8 << 20, MaxMissing: 32}
}

var (
	ErrGraphTooLarge     = errors.New("dependency graph exceeds configured bounds")
	ErrDepthExceeded     = errors.New("dependency graph depth exceeds configured bound")
	ErrIdentityConflict  = errors.New("conflicting dependency identity")
	ErrUnsupportedFormat = errors.New("unsupported lockfile format")
	ErrMissingIntegrity  = errors.New("dependency lacks artifact integrity metadata")
)

// Digest computes a deterministic graph digest for plan binding.
func (g Graph) Digest() (string, error) {
	payload := map[string]any{
		"ecosystem": g.Ecosystem,
		"format":    g.Format,
		"roots":     g.Roots,
		"nodes":     g.Nodes,
		"edges":     g.Edges,
	}
	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Validate checks bounds, edge integrity, duplicate identities and depth.
func (g *Graph) Validate(limits Limits) error {
	if limits.MaxNodes <= 0 {
		limits = DefaultLimits()
	}
	if len(g.Nodes) > limits.MaxNodes {
		return fmt.Errorf("%w: %d nodes > %d", ErrGraphTooLarge, len(g.Nodes), limits.MaxNodes)
	}
	if len(g.Edges) > limits.MaxEdges {
		return fmt.Errorf("%w: %d edges > %d", ErrGraphTooLarge, len(g.Edges), limits.MaxEdges)
	}
	byID := make(map[string]Node, len(g.Nodes))
	byNameVersion := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		if n.Name == "" || n.Version == "" {
			return fmt.Errorf("%w: node without exact name@version", ErrIdentityConflict)
		}
		if _, dup := byID[n.ID()]; dup {
			return fmt.Errorf("%w: duplicate node %s", ErrIdentityConflict, n.ID())
		}
		byID[n.ID()] = n
		key := n.Ecosystem + "/" + n.Name + "@" + n.Version
		if prev, ok := byNameVersion[key]; ok {
			if fingerprint(prev) != fingerprint(n) {
				return fmt.Errorf("%w: %s has conflicting integrity metadata", ErrIdentityConflict, key)
			}
		}
		byNameVersion[key] = n
	}
	for _, e := range g.Edges {
		if _, ok := byID[e.To]; !ok {
			return fmt.Errorf("%w: edge target %q is not a node", ErrIdentityConflict, e.To)
		}
		if e.From != "" {
			if _, ok := byID[e.From]; !ok {
				return fmt.Errorf("%w: edge source %q is not a node", ErrIdentityConflict, e.From)
			}
		}
	}
	depth := g.computeDepth(byID)
	g.MaxDepth = depth
	if limits.MaxDepth > 0 && depth > limits.MaxDepth {
		return fmt.Errorf("%w: depth %d > %d", ErrDepthExceeded, depth, limits.MaxDepth)
	}
	return nil
}

func fingerprint(n Node) string {
	digests := make([]string, 0, len(n.Digests))
	for k, v := range n.Digests {
		digests = append(digests, k+"="+v)
	}
	sort.Strings(digests)
	return n.Integrity + "|" + strings.Join(digests, ",") + "|" + n.ResolvedURL
}

func (g *Graph) computeDepth(byID map[string]Node) int {
	adj := g.adjacency()
	maxDepth := 0
	visited := make(map[string]int, len(g.Nodes))
	frontier := make([]string, 0, len(g.Roots))
	for _, r := range g.Roots {
		if _, ok := byID[r]; ok {
			visited[r] = 1
			frontier = append(frontier, r)
		}
	}
	for depth := 1; len(frontier) > 0; depth++ {
		next := make([]string, 0, len(frontier))
		for _, id := range frontier {
			for _, child := range adj[id] {
				if _, seen := visited[child]; seen {
					continue
				}
				visited[child] = depth + 1
				next = append(next, child)
			}
		}
		if len(next) > 0 {
			maxDepth = depth + 1
		}
		frontier = next
	}
	for i := range g.Nodes {
		if d, ok := visited[g.Nodes[i].ID()]; ok {
			g.Nodes[i].Depth = d
		}
	}
	return maxDepth
}

func (g Graph) adjacency() map[string][]string {
	adj := make(map[string][]string, len(g.Nodes))
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	for k := range adj {
		sort.Strings(adj[k])
	}
	return adj
}

// CountCycles reports the number of back-edges found by a bounded DFS.
func (g Graph) CountCycles() int {
	adj := g.adjacency()
	state := make(map[string]int, len(g.Nodes))
	cycles := 0
	var visit func(string)
	visit = func(id string) {
		state[id] = 1
		for _, child := range adj[id] {
			switch state[child] {
			case 1:
				cycles++
			case 0:
				visit(child)
			}
		}
		state[id] = 2
	}
	ids := make([]string, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		ids = append(ids, n.ID())
	}
	sort.Strings(ids)
	for _, id := range ids {
		if state[id] == 0 {
			visit(id)
		}
	}
	return cycles
}

// ParseNPMLockfile parses package-lock.json data (lockfileVersion 1, 2 or 3).
func ParseNPMLockfile(data []byte, limits Limits) (Graph, error) {
	if limits.MaxNodes <= 0 {
		limits = DefaultLimits()
	}
	if int64(len(data)) > limits.MaxBytes {
		return Graph{}, fmt.Errorf("%w: lockfile %d bytes > %d", ErrGraphTooLarge, len(data), limits.MaxBytes)
	}
	if err := config.ValidateJSONStrict(data, 64); err != nil {
		return Graph{}, fmt.Errorf("%w: %v", ErrUnsupportedFormat, err)
	}
	var head struct {
		LockfileVersion int `json:"lockfileVersion"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return Graph{}, fmt.Errorf("%w: %v", ErrUnsupportedFormat, err)
	}
	switch head.LockfileVersion {
	case 2, 3:
		return parseNPMv2(data, head.LockfileVersion, limits)
	case 1:
		return parseNPMv1(data, limits)
	default:
		return Graph{}, fmt.Errorf("%w: lockfileVersion %d (supported: 1, 2, 3)", ErrUnsupportedFormat, head.LockfileVersion)
	}
}

type npmPackage struct {
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Integrity            string            `json:"integrity"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional"`
	HasInstallScript     bool              `json:"hasInstallScript"`
	Link                 bool              `json:"link"`
	Name                 string            `json:"name"`
	InBundle             bool              `json:"inBundle"`
}

func parseNPMv2(data []byte, version int, limits Limits) (Graph, error) {
	var lock struct {
		Name     string                `json:"name"`
		Version  string                `json:"version"`
		Packages map[string]npmPackage `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return Graph{}, fmt.Errorf("%w: %v", ErrUnsupportedFormat, err)
	}
	if len(lock.Packages) == 0 {
		return Graph{}, fmt.Errorf("%w: lockfileVersion %d without packages map", ErrUnsupportedFormat, version)
	}
	g := Graph{
		Ecosystem:   pkgid.EcosystemNPM,
		Format:      fmt.Sprintf("npm-package-lock-v%d", version),
		RootName:    lock.Name,
		RootVersion: lock.Version,
	}
	paths := make([]string, 0, len(lock.Packages))
	for p := range lock.Packages {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	missing := make([]string, 0)
	index := make(map[string]string, len(lock.Packages)) // path -> node id
	for _, p := range paths {
		if p == "" {
			g.RootName = firstNonEmpty(lock.Packages[p].Name, g.RootName)
			g.RootVersion = firstNonEmpty(lock.Packages[p].Version, g.RootVersion)
			continue
		}
		name, ok := npmNameFromPath(p)
		if !ok {
			missing = appendBounded(missing, "unrecognized package path "+p, limits.MaxMissing)
			continue
		}
		pkg := lock.Packages[p]
		if pkg.Link {
			missing = appendBounded(missing, "workspace/link dependency "+name, limits.MaxMissing)
			continue
		}
		ver := strings.TrimSpace(pkg.Version)
		if ver == "" {
			missing = appendBounded(missing, "package without version "+p, limits.MaxMissing)
			continue
		}
		node := Node{
			Ecosystem:        pkgid.EcosystemNPM,
			Name:             name,
			Version:          ver,
			Path:             p,
			ResolvedURL:      strings.TrimSpace(pkg.Resolved),
			Integrity:        strings.TrimSpace(pkg.Integrity),
			Digests:          map[string]string{},
			Source:           classifySource(pkg.Resolved),
			Dev:              pkg.Dev,
			Optional:         pkg.Optional,
			HasInstallScript: pkg.HasInstallScript,
		}
		if node.Integrity != "" {
			if digs, err := artifact.ParseSRI(node.Integrity); err == nil {
				for _, d := range digs {
					node.Digests[d.Algorithm] = d.Hex
				}
			}
		}
		g.Nodes = append(g.Nodes, node)
		index[p] = node.ID()
	}
	if len(g.Nodes) > limits.MaxNodes {
		return Graph{}, fmt.Errorf("%w: %d nodes > %d", ErrGraphTooLarge, len(g.Nodes), limits.MaxNodes)
	}

	rootPkg := lock.Packages[""]
	for depName := range rootPkg.Dependencies {
		if id, ok := resolveNPM("", depName, index); ok {
			g.Roots = append(g.Roots, id)
		} else {
			missing = appendBounded(missing, "unresolved root dependency "+depName, limits.MaxMissing)
		}
	}
	sort.Strings(g.Roots)

	for _, p := range paths {
		if p == "" {
			continue
		}
		from, ok := index[p]
		if !ok {
			continue
		}
		pkg := lock.Packages[p]
		depNames := make([]string, 0, len(pkg.Dependencies)+len(pkg.OptionalDependencies)+len(pkg.PeerDependencies))
		for n := range pkg.Dependencies {
			depNames = append(depNames, n)
		}
		for n := range pkg.OptionalDependencies {
			depNames = append(depNames, n)
		}
		for n := range pkg.PeerDependencies {
			depNames = append(depNames, n)
		}
		sort.Strings(depNames)
		for _, depName := range depNames {
			to, ok := resolveNPM(p, depName, index)
			if !ok {
				// Peer/optional edges are frequently unsatisfied in a lockfile; only a
				// missing runtime dependency makes the closure incomplete.
				if _, runtime := pkg.Dependencies[depName]; runtime {
					missing = appendBounded(missing, "unresolved dependency "+depName+" of "+p, limits.MaxMissing)
				}
				continue
			}
			g.Edges = append(g.Edges, Edge{From: from, To: to})
		}
	}
	return finalizeNPM(g, missing, limits)
}

// v1Pkg is the recursive npm lockfileVersion 1 package node.
type v1Pkg struct {
	Version      string            `json:"version"`
	Resolved     string            `json:"resolved"`
	Integrity    string            `json:"integrity"`
	Requires     map[string]string `json:"requires"`
	Dependencies map[string]*v1Pkg `json:"dependencies"`
	Dev          bool              `json:"dev"`
	Optional     bool              `json:"optional"`
	Bundled      bool              `json:"bundled"`
}

func parseNPMv1(data []byte, limits Limits) (Graph, error) {
	var lock struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
		Dependencies map[string]*v1Pkg `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return Graph{}, fmt.Errorf("%w: %v", ErrUnsupportedFormat, err)
	}
	g := Graph{Ecosystem: pkgid.EcosystemNPM, Format: "npm-package-lock-v1", RootName: lock.Name, RootVersion: lock.Version}
	var missing []string
	byPath := map[string]string{}
	pkgByPath := map[string]*v1Pkg{}

	var walk func(parentPath string, deps map[string]*v1Pkg, depth int)
	walk = func(parentPath string, deps map[string]*v1Pkg, depth int) {
		if depth > limits.MaxDepth+1 || len(g.Nodes) > limits.MaxNodes {
			missing = appendBounded(missing, "lockfile v1 nesting exceeded bounds", limits.MaxMissing)
			return
		}
		names := make([]string, 0, len(deps))
		for n := range deps {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			pkg := deps[name]
			if pkg == nil || strings.TrimSpace(pkg.Version) == "" {
				missing = appendBounded(missing, "package without version "+name, limits.MaxMissing)
				continue
			}
			nodePath := "node_modules/" + name
			if parentPath != "" {
				nodePath = parentPath + "/node_modules/" + name
			}
			node := Node{
				Ecosystem:   pkgid.EcosystemNPM,
				Name:        name,
				Version:     pkg.Version,
				Path:        nodePath,
				ResolvedURL: pkg.Resolved,
				Integrity:   pkg.Integrity,
				Digests:     map[string]string{},
				Source:      classifySource(pkg.Resolved),
				Dev:         pkg.Dev,
				Optional:    pkg.Optional,
			}
			if pkg.Integrity != "" {
				if digs, err := artifact.ParseSRI(pkg.Integrity); err == nil {
					for _, d := range digs {
						node.Digests[d.Algorithm] = d.Hex
					}
				}
			}
			g.Nodes = append(g.Nodes, node)
			byPath[nodePath] = node.ID()
			pkgByPath[nodePath] = pkg
			walk(nodePath, pkg.Dependencies, depth+1)
		}
	}
	walk("", lock.Dependencies, 0)

	// Root edges: v1 has no root dependency map, so top-level entries are roots.
	topNames := make([]string, 0, len(lock.Dependencies))
	for n := range lock.Dependencies {
		topNames = append(topNames, n)
	}
	sort.Strings(topNames)
	for _, n := range topNames {
		if id, ok := byPath["node_modules/"+n]; ok {
			g.Roots = append(g.Roots, id)
		}
	}

	// Edges from each node's requires map, resolved upward like npm does.
	nodePaths := make([]string, 0, len(byPath))
	for p := range byPath {
		nodePaths = append(nodePaths, p)
	}
	sort.Strings(nodePaths)
	for _, p := range nodePaths {
		from := byPath[p]
		pkg := pkgByPath[p]
		if pkg == nil {
			continue
		}
		reqNames := make([]string, 0, len(pkg.Requires))
		for n := range pkg.Requires {
			reqNames = append(reqNames, n)
		}
		sort.Strings(reqNames)
		for _, depName := range reqNames {
			if id, ok := resolveNPM(p, depName, byPath); ok {
				g.Edges = append(g.Edges, Edge{From: from, To: id})
			} else {
				missing = appendBounded(missing, "unresolved dependency "+depName+" of "+p, limits.MaxMissing)
			}
		}
	}
	return finalizeNPM(g, missing, limits)
}

func finalizeNPM(g Graph, missing []string, limits Limits) (Graph, error) {
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		return g.Edges[i].To < g.Edges[j].To
	})
	g.Edges = dedupeEdges(g.Edges)
	if err := g.Validate(limits); err != nil {
		return Graph{}, err
	}
	g.Cycles = g.CountCycles()
	pinned := true
	unhashed := make([]string, 0)
	for _, n := range g.Nodes {
		if len(n.Digests) == 0 && n.Integrity == "" {
			pinned = false
			unhashed = appendBounded(unhashed, n.ID(), limits.MaxMissing)
		}
	}
	g.Completeness = Completeness{
		ClosureEstablished: len(missing) == 0,
		PinnedSet:          pinned,
		Missing:            missing,
	}
	if len(missing) > 0 {
		g.Completeness.Reason = "LOCKFILE_EDGE_UNRESOLVED"
	} else if !pinned {
		g.Completeness.Reason = "LOCKFILE_NODE_MISSING_INTEGRITY"
		g.Completeness.Missing = unhashed
	}
	return g, nil
}

func resolveNPM(fromPath, depName string, index map[string]string) (string, bool) {
	base := fromPath
	for {
		candidate := "node_modules/" + depName
		if base != "" {
			candidate = base + "/node_modules/" + depName
		}
		if id, ok := index[candidate]; ok {
			return id, true
		}
		if base == "" {
			return "", false
		}
		idx := strings.LastIndex(base, "/node_modules/")
		if idx < 0 {
			base = ""
			continue
		}
		base = base[:idx]
	}
}

func npmNameFromPath(p string) (string, bool) {
	const marker = "node_modules/"
	idx := strings.LastIndex(p, marker)
	if idx < 0 {
		return "", false
	}
	name := p[idx+len(marker):]
	if name == "" || strings.Contains(name, "/node_modules/") {
		return "", false
	}
	if strings.HasPrefix(name, "@") {
		if strings.Count(name, "/") != 1 {
			return "", false
		}
	} else if strings.Contains(name, "/") {
		return "", false
	}
	return name, true
}

func classifySource(resolved string) Source {
	low := strings.ToLower(strings.TrimSpace(resolved))
	switch {
	case low == "":
		return SourceUnsupportedKind
	case strings.HasPrefix(low, "git+"), strings.HasPrefix(low, "git:"),
		strings.HasPrefix(low, "github:"), strings.HasPrefix(low, "gitlab:"),
		strings.HasPrefix(low, "bitbucket:"), strings.HasPrefix(low, "ssh:"):
		return SourceGit
	case strings.HasPrefix(low, "file:"):
		if strings.HasSuffix(low, ".tgz") || strings.HasSuffix(low, ".tar.gz") {
			return SourceLocalArchive
		}
		return SourceLocalDirectory
	case strings.HasPrefix(low, "https://"), strings.HasPrefix(low, "http://"):
		return SourceRegistry
	default:
		return SourceUnsupportedKind
	}
}

// ParsePythonRequirements parses an exact-pinned, hash-carrying requirements file.
func ParsePythonRequirements(data []byte, limits Limits) (Graph, error) {
	if limits.MaxNodes <= 0 {
		limits = DefaultLimits()
	}
	if int64(len(data)) > limits.MaxBytes {
		return Graph{}, fmt.Errorf("%w: requirements %d bytes > %d", ErrGraphTooLarge, len(data), limits.MaxBytes)
	}
	g := Graph{Ecosystem: pkgid.EcosystemPyPI, Format: "python-requirements-hashes", Roots: []string{}}
	var missing []string
	var pending string
	lineNo := 0
	for _, rawLine := range strings.Split(string(data), "\n") {
		lineNo++
		line := strings.TrimSpace(rawLine)
		if pending != "" {
			line = pending + " " + line
			pending = ""
		}
		if strings.HasSuffix(line, "\\") {
			pending = strings.TrimSpace(strings.TrimSuffix(line, "\\"))
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-r") || strings.HasPrefix(line, "--requirement") ||
			strings.HasPrefix(line, "-c") || strings.HasPrefix(line, "--constraint") {
			missing = appendBounded(missing, fmt.Sprintf("line %d includes another requirements file", lineNo), limits.MaxMissing)
			continue
		}
		if strings.HasPrefix(line, "-e") || strings.HasPrefix(line, "--editable") {
			missing = appendBounded(missing, fmt.Sprintf("line %d is an editable install", lineNo), limits.MaxMissing)
			continue
		}
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			missing = appendBounded(missing, fmt.Sprintf("line %d is a direct URL requirement", lineNo), limits.MaxMissing)
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		ref := parts[0]
		id, err := pkgid.Parse(pkgid.EcosystemPyPI, ref, pkgid.Options{})
		if err != nil || id.ConstraintKind != pkgid.ConstraintExact || id.ExactVersion == "" {
			missing = appendBounded(missing, fmt.Sprintf("line %d is not an exact pin", lineNo), limits.MaxMissing)
			continue
		}
		node := Node{
			Ecosystem: pkgid.EcosystemPyPI,
			Name:      id.CanonicalName,
			Version:   id.ExactVersion,
			Source:    SourceRegistry,
			Digests:   map[string]string{},
		}
		hasHash := false
		for _, token := range parts[1:] {
			if !strings.HasPrefix(token, "--hash=") {
				continue
			}
			d, dErr := artifact.ParseDigest(strings.TrimPrefix(token, "--hash="))
			if dErr != nil {
				return Graph{}, fmt.Errorf("line %d: %w", lineNo, dErr)
			}
			node.Digests[d.Algorithm] = d.Hex
			hasHash = true
		}
		if !hasHash {
			missing = appendBounded(missing, "no --hash for "+node.Name, limits.MaxMissing)
		}
		g.Nodes = append(g.Nodes, node)
	}
	if pending != "" {
		return Graph{}, fmt.Errorf("%w: unterminated line continuation", ErrUnsupportedFormat)
	}
	if len(g.Nodes) > limits.MaxNodes {
		return Graph{}, fmt.Errorf("%w: %d nodes > %d", ErrGraphTooLarge, len(g.Nodes), limits.MaxNodes)
	}
	if err := g.Validate(limits); err != nil {
		return Graph{}, err
	}
	pinned := true
	for _, n := range g.Nodes {
		if len(n.Digests) == 0 {
			pinned = false
		}
	}
	// A requirements file never encodes dependency edges. It can at most establish a
	// complete pinned artifact set, which is not the same thing as a closure.
	g.Completeness = Completeness{
		ClosureEstablished: false,
		PinnedSet:          pinned,
		Reason:             "REQUIREMENTS_FILE_HAS_NO_EDGE_INFORMATION",
		Missing:            missing,
	}
	return g, nil
}

func dedupeEdges(edges []Edge) []Edge {
	out := edges[:0]
	var prev Edge
	for i, e := range edges {
		if i > 0 && e == prev {
			continue
		}
		out = append(out, e)
		prev = e
	}
	return out
}

func appendBounded(list []string, item string, max int) []string {
	if max <= 0 || len(list) < max {
		return append(list, item)
	}
	return list
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
