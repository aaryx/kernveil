package integration_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/supplypolicy"
	"github.com/kernveil/kernveil/internal/vuln"
)

func mission02Policy(t testing.TB) *supplypolicy.Engine {
	t.Helper()
	e, err := supplypolicy.New(supplypolicy.DefaultPolicy())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	return e
}

func mission02Candidate(t testing.TB, allow bool) supplypolicy.Candidate {
	t.Helper()
	id, err := pkgid.Parse("npm", "pkg@1.2.3", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	g := &depgraph.Graph{
		Ecosystem: "npm",
		Nodes: []depgraph.Node{{
			Ecosystem: "npm", Name: "pkg", Version: "1.2.3",
			Source: depgraph.SourceRegistry, Digests: map[string]string{"sha256": digest.Hex},
		}},
		Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
	}
	c := supplypolicy.Candidate{
		Identity:          id,
		MetadataPresent:   true,
		MetadataFetchedAt: time.Now().UTC(),
		PackageAgeDays:    intPtr(400),
		VersionAgeDays:    intPtr(40),
		Artifacts: []supplypolicy.ArtifactEvidence{{
			Filename: "pkg-1.2.3.tgz", DeclaredDigests: []artifact.Digest{digest}, VerifiedDigest: digest.String(),
		}},
		Vulnerabilities: vuln.Result{Status: vuln.StatusNone},
		Graph:           g,
	}
	if !allow {
		c.Artifacts[0].VerifiedDigest = "sha256:" + strings.Repeat("b", 64)
	}
	return c
}

func intPtr(v int) *int { return &v }

// BenchmarkSupplyPolicyEvaluate measures the deterministic decision path.
func BenchmarkSupplyPolicyEvaluate(b *testing.B) {
	e := mission02Policy(b)
	c := mission02Candidate(b, true)
	now := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if d := e.Evaluate(c, now); !d.Allowed {
			b.Fatal("unexpected denial")
		}
	}
}

// BenchmarkArtifactHash measures streaming SHA-256 verification throughput.
func BenchmarkArtifactHash(b *testing.B) {
	payload := bytes.Repeat([]byte("k"), 10<<20)
	sum := sha256.Sum256(payload)
	exp := artifact.Expected{Digests: []artifact.Digest{{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}}}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := artifact.VerifyReader(bytes.NewReader(payload), exp); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPlanDigest measures immutable plan digest construction.
func BenchmarkPlanDigest(b *testing.B) {
	root, _ := pkgid.Parse("npm", "app@1.0.0", pkgid.Options{})
	digest := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	p := installplan.Plan{
		Ecosystem: "npm", Operation: installplan.OperationNPMCI,
		TargetDir: os.TempDir(), InstallInput: "package-lock.json",
		InstallInputDigest: installplan.InputDigest([]byte("lock")),
		RootIdentity:       root, PolicyVersion: "v1", PolicyDigest: strings.Repeat("b", 64),
		Graph: depgraph.Graph{Ecosystem: "npm", Nodes: []depgraph.Node{{Ecosystem: "npm", Name: "app", Version: "1.0.0", Source: depgraph.SourceRegistry}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true}},
		Artifacts: []installplan.ArtifactRecord{{Ecosystem: "npm", Name: "app", Version: "1.0.0", Filename: "app.tgz",
			Digests: []artifact.Digest{digest}, VerifiedDigest: digest.String(), Status: installplan.VerificationVerified}},
		Verification: installplan.Verification{ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := installplan.New(p, time.Now()); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkNPMGraphParse measures bounded lockfile parsing.
func BenchmarkNPMGraphParse(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{`)
	for i := 0; i < 200; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"p%d":"1.0.0"`, i)
	}
	sb.WriteString(`}}`)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, `,"node_modules/p%d":{"version":"1.0.0","resolved":"https://registry.npmjs.org/p%d/-/p%d-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`, i, i, i)
	}
	sb.WriteString(`}}`)
	data := []byte(sb.String())
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := depgraph.ParseNPMLockfile(data, depgraph.DefaultLimits()); err != nil {
			b.Fatal(err)
		}
	}
}

// TestMission02PolicyLatency reports measured percentiles over real samples.
func TestMission02PolicyLatency(t *testing.T) {
	if os.Getenv("KERNVEIL_PERF") != "1" {
		t.Skip("set KERNVEIL_PERF=1 to run latency sampling")
	}
	e := mission02Policy(t)
	c := mission02Candidate(t, true)
	now := time.Now()
	// Samples are batches so the operating-system clock can resolve them; each
	// reported value is the measured per-evaluation cost within that batch.
	const samples = 200
	const batch = 1000
	durations := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		for j := 0; j < batch; j++ {
			_ = e.Evaluate(c, now)
		}
		durations = append(durations, time.Since(start)/batch)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p50 := durations[samples*50/100]
	p95 := durations[samples*95/100]
	p99 := durations[samples*99/100]
	var total time.Duration
	for _, d := range durations {
		total += d
	}
	t.Logf("policy evaluation samples=%d p50=%s p95=%s p99=%s mean=%s", samples, p50, p95, p99, total/samples)
}

// TestMission02Endurance runs a bounded mixed workload and checks decision integrity.
func TestMission02Endurance(t *testing.T) {
	if os.Getenv("KERNVEIL_ENDURANCE") != "1" {
		t.Skip("set KERNVEIL_ENDURANCE=1 to run the endurance workload")
	}
	ops := 10000
	if raw := os.Getenv("KERNVEIL_ENDURANCE_OPS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			ops = v
		}
	}
	e := mission02Policy(t)
	allow := mission02Candidate(t, true)
	deny := mission02Candidate(t, false)
	now := time.Now()

	runtime.GC()
	startGoroutines := runtime.NumGoroutine()
	start := time.Now()
	allowed, denied := 0, 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := 8
	perWorker := ops / workers
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			localAllow, localDeny := 0, 0
			for i := 0; i < perWorker; i++ {
				c := allow
				if (i+w)%2 == 0 {
					c = deny
				}
				if d := e.Evaluate(c, now); d.Allowed {
					localAllow++
				} else {
					localDeny++
				}
			}
			mu.Lock()
			allowed += localAllow
			denied += localDeny
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	runtime.GC()
	endGoroutines := runtime.NumGoroutine()

	total := allowed + denied
	if total != perWorker*workers {
		t.Fatalf("expected %d decisions, got %d", perWorker*workers, total)
	}
	if denied != perWorker*workers/2 {
		t.Fatalf("expected exactly half denied, got %d/%d", denied, total)
	}
	if endGoroutines > startGoroutines+2 {
		t.Fatalf("goroutine growth: start=%d end=%d", startGoroutines, endGoroutines)
	}
	t.Logf("endurance ops=%d allowed=%d denied=%d elapsed=%s goroutines=%d/%d", total, allowed, denied, elapsed, startGoroutines, endGoroutines)
}

// TestMission02ConcurrentDeterminism proves concurrent evaluation is race-free and stable.
func TestMission02ConcurrentDeterminism(t *testing.T) {
	e := mission02Policy(t)
	c := mission02Candidate(t, true)
	now := time.Now()
	first := e.Evaluate(c, now)
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				got := e.Evaluate(c, now)
				if got.Allowed != first.Allowed || got.PrimaryReason != first.PrimaryReason {
					errs <- fmt.Sprintf("decision drift: %+v vs %+v", got, first)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}
