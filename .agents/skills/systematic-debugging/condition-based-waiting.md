# Condition-Based Waiting

Adapted from Jesse Vincent's `systematic-debugging/condition-based-waiting.md` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Core Principle

Wait for an observable state transition or synchronization signal — never guess how long an asynchronous operation will take using arbitrary `time.Sleep`. Arbitrary sleeps pass on idle developer machines and flake under `-race` or CI load.

## Go Synchronization Preferences (Strongest to Weakest)

1. **Explicit channels, `sync.WaitGroup`, or barriers:** Signal readiness and completion directly from the goroutine or fake peer.
2. **Deterministic fake clocks / `testing/synctest` (Go 1.25+):** Use synthetic time bubbles when testing deadlines, tickers, and cancellation ordering.
3. **Bounded condition polling (last resort for external processes/OS state):** Poll the real condition on a short interval (e.g., 10ms) with a strict deadline (`context.WithTimeout` / `time.After`) and an informative timeout failure message naming the unmet condition.

## Common Mistakes

- **Sleeping `50ms` after `go startServer()`** instead of waiting on a ready channel or bound listener address.
- **Polling without a deadline**, causing hung CI builds when the condition never becomes true.
- **Polling in a tight spin loop** without yielding/interval, starving CPU under `-race`.
- **Caching stale state outside the poll loop** instead of reading fresh synchronized state on each check.

## When a Real Wait Is Legitimate

Only when testing actual wall-clock timeout or rate-limit behavior where synthetic clocks cannot be injected — and even then, first wait deterministically for the setup condition, then document why the bounded real wait is required.
