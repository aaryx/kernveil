# Mission 05 Handoff

## Prerequisites Completed in Mission 04 (`0.4.0-mission04`)
- **Cryptographic Identity & Keyring (`internal/keyring`, `internal/identity`):** Ed25519ctx key generation, rotation, revocation, external public-key trust registration, `kvs-*` domain-bound sessions, and persistent monotonic clock floor.
- **Scoped Capabilities & Canonical Binding (`internal/capabilitytoken`):** Signed bearer tokens bound via `"kernveil-cap-v1:" + domain` contexts and salted canonical SHA-256 `ActionDigest` recomputed inside the supervisor.
- **Human Approval State Machine & Single-Use Replay Prevention (`internal/approval`, `internal/authorization`):** Bounded pending queues (`DefaultMaxPending = 256`), non-self-approval (`ErrSelfApproval`), durable revocation ledgers (`revocations.json`), OS-atomic `O_CREATE|O_EXCL` single-use claim tombstones (`claims/*.claim`), mandatory Schema v3 audit commits prior to dispatch, and `OUTCOME_UNKNOWN` terminal tracking.
- **Integrated Enforcement:** `gateway`, `installer`, `runtimeexec`, `HostContext.WithAuthStores` (Landlock/mount isolation of keyring & approvals), `policy` (`REQUIRE_APPROVAL` with `DENY` finality), and CLI (`identity`, `capability`, `approval`, `session`, `proxy`, `install apply`, `run`).

## Recommended Mission 05 Scope
1. **External Signed Audit Checkpoints & Tamper Evidence:** Anchoring local hash chains (`audit.jsonl`) to external append-only/signed checkpoints to detect tail truncation or from-genesis rewrite.
2. **Distributed / Multi-Approver & Hardware-Backed Custody:** Optional hardware/KMS/OS keystore sealing for private Ed25519 seeds and mTLS/proof-of-possession upgrades where applicable.
3. **Streamable HTTP MCP Transport & Cgroups v2 Enforced Quotas:** Extending mediation beyond stdio MCP and best-effort rlimits.
4. **Sigstore / SLSA Bundle Verification & Bare-Metal / Multi-Distro Execution:** Upstream `pip`/`npm` integration tests on full Python/Node Linux environments cleanly wired via CI.
