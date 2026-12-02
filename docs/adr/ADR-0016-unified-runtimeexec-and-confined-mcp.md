# ADR-0016: Unified Execution Runtime (`internal/runtimeexec`), Host-Context Profile Validation, and Confined MCP/Installer Integration

## Status

Accepted (Mission 03.1)

## Context

Prior to Mission 03.1, KERNVEIL maintained separate subprocess execution paths:
- `internal/execution` (`execution.Start`) for `GATEWAY`/`MONITOR` MCP servers and `tools list`/`inspect` discovery.
- `internal/installer` (`OSRunner`) duplicating `exec.CommandContext` + output tail buffers for installer mediation.
- `internal/sandbox` (`Launch`) hardwired to blocking execution using `os.Stdin`/`os.Stdout`/`os.Stderr`, leaving `proxy --profile` and confined installer execution unimplemented.

Additionally, profile validation placed host-home rejection solely inside profile generation (`builtin.go`), had only basename-level credential checks, and omitted session-ID binding inside `BoundaryEvidence`, while shared-journal concurrency caused sequence collisions when both `sandbox` and `gateway` appended to the same audit path.

## Decision

1. **Introduce `internal/runtimeexec` as the single subprocess coordinator** exposing `Start(ctx, Spec) (*Process, error)` and `Run(ctx, Spec, maxBytes) (RunResult, error)` across `ModeUnconfined` (`execution.Start`) and `ModeConfined` (`sandbox.StartConfined`).
2. **Add streaming `sandbox.StartConfined`** sharing `prepareLaunch` validation, single shared `*audit.Journal` ownership (`Request.AuditJournal`), stage-2 setup, `/proc` attestation, and process-group teardown with blocking `sandbox.Launch`.
3. **Separate structural and host-context validation (`internal/sandbox/hostcontext.go`)**: keep `Profile.Validate()` identity-free while enforcing segment-level credential refusal, `/root`, wholesale `/proc`/`/sys`, and `WriteFiles` vs `ExecRoots`, and add `ValidateHostContext(p, hc)` invoked by supervisors for both generated and manually authored profiles.
4. **Bind `SessionID` into `launchSpec` and `BoundaryEvidence`**, verified alongside `ProfileDigest`, `Executable`, `Uid`, `CapEff`, `NoNewPrivs`, `Seccomp`, and 6 distinct namespace inodes before ACK.
5. **Integrate `proxy --profile`, `tools list|inspect --profile`, and `install apply --profile`** through `runtimeexec`, strictly refusing silent downgrade off `linux/amd64`.

## Consequences

- Zero duplicated process execution loops remain across `execution`, `gateway`, `cli`, and `installer`.
- Confined MCP stdio preserves pure stdout JSON-RPC 2.0 frames while isolating stage-2 attestation on private descriptors `3..5` and draining `stderr` concurrently into bounded 64 KiB tail buffers.
- Upstream installer binaries (`pip`, `npm`) still require an authorized Linux environment carrying Python/Node runtimes; `internal/installer` fails closed if `--profile` is requested without kernel confinement support.
