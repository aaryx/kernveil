---
name: golang-concurrency
description: "Review and design Go concurrency: goroutine ownership, structured lifecycle, channels, select with cancellation, sync primitives, errgroup, worker pools, race prevention and leak testing."
license: MIT
metadata:
  version: "1.2.1-kernveil.1"
  domains: "A"
---

# Go Concurrency

Adapted from Samuel Berthe's `golang-concurrency` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Activation Triggers

Use when:
- Designing, implementing, or reviewing concurrent Go code (goroutines, channels, `select`, `sync`, `sync/atomic`, `errgroup`, worker pools, pipelines).
- Diagnosing or preventing goroutine leaks, deadlocks, lock-order inversions, data races, or unbounded concurrency.
- Choosing between channels, mutexes, `RWMutex`, `sync.Map`, `sync.Once`, `sync.Pool`, and typed atomics.

Do not use for:
- Single-threaded error formatting or CLI UX (use `kernveil-go-engineering` or `kernveil-cli-engineering`).
- Context propagation rules across service boundaries without goroutine coordination (use `golang-context`).

## Core Engineering Guidance

### Structured Concurrency and Ownership
1. **Every goroutine has an explicit owner, cancellation trigger, and observed join.** Before spawning a goroutine, state: who signals stop, how blocked I/O or channel ops unblock on cancellation, and who waits for completion (`sync.WaitGroup` or `errgroup.Group`).
2. **Default to synchronous execution** unless concurrency is required by I/O multiplexing, isolation boundaries, or measured throughput needs.
3. **Bound concurrency and queues explicitly.** Never spawn an unbounded goroutine per incoming request, message, or file. Use bounded semaphores, fixed worker pools, or `errgroup.SetLimit(n)` (if approved in Mission 00).
4. **Call `wg.Add(1)` before `go func()`, never inside the goroutine.** Calling `Add` inside the spawned goroutine races with `wg.Wait()`.

### Channels and `select`
1. **Only the sender closes a channel.** Closing from a receiver or closing twice panics. With multiple senders, coordinate closure via a `sync.WaitGroup` and a dedicated closer goroutine, or signal termination via `ctx.Done()` without closing the shared channel.
2. **Specify channel direction in signatures (`chan<- T`, `<-chan T`)** so the compiler enforces ownership.
3. **Default to unbuffered channels** so backpressure is explicit; justify any buffer size with bounded memory and deadlock analysis.
4. **Always pair blocking sends and receives with `ctx.Done()` in `select`** so caller cancellation unblocks workers cleanly. Remember Go `select` chooses pseudo-randomly when multiple cases are ready — if cancellation must take priority over work admission, check `ctx.Err() != nil` before entering the work path.
5. **Transfer immutable values or ownership-transferred copies over channels**, not mutable shared pointers, slices, or maps.

### Synchronization Primitives and Memory Model
- **`sync.Mutex`**: Keep critical sections minimal; **never hold a mutex across blocking I/O, network calls, subprocess waits, or callbacks into external code**. Define and document a strict lock acquisition order whenever multiple locks exist.
- **`sync.RWMutex`**: Never upgrade an `RLock` to `Lock` in the same goroutine (deadlocks) and avoid recursive `RLock` (deadlocks if a writer is queued).
- **`sync/atomic`**: Use typed atomics (`atomic.Bool`, `atomic.Int64`, `atomic.Pointer[T]`) for independent flags, counters, and immutable config/policy snapshot swaps. Do not compose multiple independent atomic operations expecting a multi-field transaction.
- **`sync.Map`**: Appropriate only for disjoint-key or write-once/read-many workloads; for general concurrent maps with mixed writes, benchmark `sync.RWMutex` + typed `map[K]V` first. Concurrent unsynchronized map read/write triggers an unrecoverable runtime fatal error (not catchable by `recover`).
- **`sync.Once` / `OnceFunc` / `OnceValue`**: Use for one-time initialization; never call recursively from inside the `Once` callback (deadlock).
- **`sync.Pool`**: Always reset/scrub sensitive buffers before `Put`; never assume items persist across GC cycles; never retain slices into pooled backing arrays after returning to the pool.
- **Timers in loops**: Never call `time.After(d)` inside a hot `for`/`select` loop without understanding allocation churn (and timer retention on Go <1.23). Prefer `time.NewTimer` + explicit `Stop()` and drain/reset semantics per the target Go toolchain.

## Security Invariants

- Concurrency must never bypass authorization, policy snapshot atomicity, or mandatory audit durability: swap policy snapshots atomically via immutable structs, never by mutating shared policy maps in place.
- Mandatory audit writes must not be detached into unjoined fire-and-forget goroutines; failure to record mandatory audit must fail closed before allowing new protected effects.
- Resource bounds (max concurrent sessions, in-flight requests, queue lengths, worker pools) are security controls against denial-of-service exhaustion.
- Panics inside spawned goroutines crash the entire Go process unless handled deliberately; never swallow panics silently at security boundaries — fail closed, log redacted diagnostics, and preserve integrity.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Fire-and-forget `go doWork()` | Leaks goroutines, races shutdown, drops errors and audit failures | Track with `WaitGroup`/owner and propagate `ctx` + error channel |
| Holding `sync.Mutex` across I/O or channel send | Causes lock convoy, deadlocks on cancellation, starves policy reloads | Copy needed state under lock, release lock, then perform I/O |
| Sending struct containing slice/map over channel and mutating after send | Data race on shared backing array/map | Deep-copy or freeze immutable snapshots before sending |
| `select` on `ch` without `ctx.Done()` | Worker hangs forever after peer disconnects or caller cancels | Always select on `ctx.Done()` for both sends and receives |
| Checking `len(ch)` before send/receive | TOCTOU race between check and operation | Use non-blocking `select { case ...: default: }` |
| Sleeping in tests (`time.Sleep`) to wait for goroutines | Flaky under `-race` and CI load; hides real races | Synchronize via channels, `WaitGroup`, barriers, or `testing/synctest` (Go 1.25+) |
| Treating `-race` pass as proof of race-freedom | Go race detector only flags races on executed interleavings | Stress interleavings, combine with ownership review and bounded fuzz/concurrent tests |

## Required Verification Procedures

1. Run `go test -race -count=1 ./...` on all concurrent packages (note: requires CGO/platform support; if unsupported on a host, record as `NOT RUN`, never `PASS`).
2. Verify goroutine leak absence after cancellation, client disconnect, error injection, and graceful shutdown (via `runtime.NumGoroutine()` stability checks or an approved leak checker such as `goleak` if selected in Mission 00).
3. Test bounded backpressure: fill queues to capacity, verify admission rejection or blocking respects `ctx.Done()`, and verify zero hung workers on shutdown.
4. Exercise concurrent policy-snapshot reads during reloads under `-race`.

## Explicit Limitations

- This skill does not authorize adding external dependencies (`errgroup`, `goleak`, etc.) without Mission 00/user approval.
- Go toolchain features (`testing/synctest`, `WaitGroup.Go`, timer GC behavior) depend on the Go version chosen in Mission 00; verify `go.mod` toolchain constraints before using newer APIs.
- Static concurrency review and `-race` testing reduce race risk but do not mathematically prove deadlock-freedom or race-freedom across all schedules.

## Authoritative References

- [The Go Memory Model](https://go.dev/ref/mem)
- [Effective Go: Concurrency](https://go.dev/doc/effective_go#concurrency)
- [Go Blog: Pipelines and Cancellation](https://go.dev/blog/pipelines)
- [Go Race Detector](https://go.dev/doc/articles/race_detector)
- [pkg.go.dev/sync](https://pkg.go.dev/sync)

## Acceptance Criteria

- Every spawned goroutine in reviewed code has a documented owner, cancellation path, and observed termination before shutdown returns.
- All shared mutable state is protected by documented synchronization or replaced by immutable atomic snapshots.
- Concurrent unit/stress tests exercise cancellation, full-queue backpressure, shutdown draining, and pass with `-race` where supported.
