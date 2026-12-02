---
name: golang-context
description: "Review Go context propagation, cancellation ownership and bounded cleanup across KERNVEIL request boundaries."
license: MIT
metadata:
  version: "1.3.1-kernveil.1"
---

# Go context propagation

Adapted from Samuel Berthe's golang-context. See ATTRIBUTION.md and LICENSE.

## Practices
Pass context as the first argument through service, database and HTTP boundaries. Never pass nil or silently replace request context with Background. Background belongs at lifecycle roots; TODO marks unresolved design, not completion.

Call each derived cancel function on all paths or transfer ownership explicitly. Use typed private keys for request metadata; do not hide ordinary arguments or dependencies in values. Caller-supplied identity is not authenticated merely by storing it in context.

Cancellation is cooperative: it does not join goroutines, undo effects, guarantee remote cancellation or kill all subprocess descendants. Every worker needs an owner and observed termination. Bound concurrency/queues; cancellation must unblock pending sends/receives.

WithoutCancel removes cancellation and deadlines. Use only for explicitly owned cleanup with a new bounded deadline and shutdown tracking. Mandatory audit cannot be detached fire-and-forget. Decide durability/failure semantics before success. AfterFunc may race normal cleanup; synchronize ownership and wait when needed.

## Prohibited practices
No unbounded workers, implicit background audit success, secrets in logs or new context-handling dependencies. This skill grants no execution/network permissions.

## Validation and acceptance
Test already-cancelled contexts, expiry, disconnects, blocked I/O, simultaneous cleanup and shutdown. Verify worker exit and resource closure without races, including audit failures. Run appropriate tests, vet and supported race detection.

## Reference
https://pkg.go.dev/context
