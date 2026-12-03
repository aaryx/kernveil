# KERNVEIL Security Limitations

Mission 00 limitations 1–7 remain accurate and are kept. Mission 01 additions follow.

1. **`GATEWAY` mode only (no OS confinement).** `kernveil proxy` runs the upstream MCP server as an
   OS subprocess with the host user's privileges. No namespaces, Landlock, seccomp, or cgroups.
   Requesting `CONFINED` fails closed.
2. **Upstream implementation trust.** Authorizing `(server_id, tool_name)` does not prove the
   upstream executes what its metadata suggests.
3. **Local audit hash-chain limits.** Without an external checkpoint (Mission 05), an attacker with
   write access can truncate or rewrite the chain.
4. **Heuristic secret redaction.** Configured key names are redacted; arbitrary unlabeled secrets in
   free-form upstream error strings are not guaranteed to be caught.
5. **Supply-chain scope (metadata only).** Existence, allow/deny lists, and age. No digest,
   provenance, dependency tree, or installer interception.
6. **Approval-required rules fail closed.** No human approval backend exists yet.
7. **Host toolchain history.** Mission 00 was authored on a host without Go; that gap is closed on
   Windows AMD64 (all gates executed), but Linux and macOS runtime verification remain `NOT RUN`.

## Mission 01 additions

8. **Metadata integrity ≠ behaviour integrity (central limitation).** A fingerprint binds the
   advertised definition. The upstream can:
   - serve different code with byte-identical metadata;
   - change behaviour after discovery without emitting `notifications/tools/list_changed`;
   - mutate external state during any call that is authorized.
   KERNVEIL detects *advertised* change only. Trust means "a human approved this exact advertised
   definition", never "this tool is safe".
9. **No executable, interpreter, or dependency identity.** The configured command is launched, not
   verified. For interpreters (`python`, `node`, `npx`), hashing the interpreter would say nothing
   about the script or its imports even if it were implemented.
10. **Fingerprint profile is not RFC 8785.** Numbers are preserved lexically and only a fixed field
    set is bound. Semantically equivalent JSON with different number spelling yields different
    digests. This is a deliberate, documented narrowing, not a conformance claim.
11. **Schema support is a subset.** `$ref`, `allOf`/`anyOf`/`oneOf`/`not`, conditionals,
    `patternProperties`, format assertions, and remote references are refused at compile time. A
    tool whose schema needs them cannot be called while validation is enabled — by design, to avoid
    silently ignoring constraints.
12. **No response-schema validation.** `outputSchema` is fingerprinted but upstream responses are
    not validated against it.
13. **Cancellation is best-effort.** KERNVEIL stops waiting and records `UPSTREAM_TIMEOUT` with
    outcome `UNKNOWN`; the upstream may complete the work anyway. Absence of an outcome is not
    absence of a side effect.
14. **Stdio only.** No Streamable HTTP transport, so HTTP-only clients need an external bridge that
    KERNVEIL does not mediate.
15. **Diagnostics are bounded for upstream stderr, synchronous for the gateway sink.** Upstream
    stderr is copied by a dedicated goroutine into a 64 KiB ring buffer, so a flooding upstream
    cannot fill the pipe and deadlock the request path. The gateway's own diagnostics are written
    synchronously to the `diagOut` sink supplied by the host: a host that supplies a blocking sink
    can stall the request path. Tests use `io.Discard` or an in-memory buffer, so **slow diagnostic
    sink behaviour is NOT TESTED**; hosts must drain or discard. Mandatory audit records are
    separate and never dropped.
16. **Trust store is local and unsigned.** Anyone who can write the trust file can enroll a tool,
    subject only to the digest field being recomputed. Configuration and trust-file integrity are
    Mission 02/05 work.
17. **No multi-writer coordination for the trust store.** Two processes enrolling concurrently rely
    on atomic rename; last writer wins and the other's change is lost. `kernveil trust` is intended
    for administrative use, not concurrent automation.
18. **Static analysis coverage is partial.** govulncheck was executed; gosec/golangci-lint/
    gitleaks/osv-scanner were not installed or run in this environment (see Phase U evidence).
19. **Native Linux/macOS execution not verified.** Cross-compilation only.
20. **Fuzzing is sampling, not proof.** 10 targets ran time-bounded with zero crashes; that does not
    establish absence of defects.

## Mission 02 additions

21. **Installer mediation is not OS confinement.** The mediated `npm ci`/`pip install` child runs
    with the invoking user's authority. No namespaces, seccomp, Landlock, cgroups, job objects or
    network egress control. Other installs, terminals and agents are unmediated (Mission 03).
22. **No real package-manager execution was verified.** Evidence uses injected executors and CLI
    subprocess tests that never dispatch a real installer. `OSRunner` branches are largely
    uncovered; live `npm`/`pip` acceptance is `NOT RUN`.
23. **Provenance is narrow and unsupported by default.** Sigstore bundles, Fulcio identities, Rekor
    inclusion proofs, SLSA certification and transparency logs are not implemented. The keyed
    Ed25519 profile verifies only what a locally configured key signed; key custody is external.
24. **No name-similarity/typosquat scoring.** Slopsquatting signals are existence, version, age,
    explicit lists, metadata completeness, provenance and advisories. Edit-distance/confusable
    signals are deliberately absent; the USENIX study shows many hallucinations are not near-misses.
25. **Resolution is import-only.** No npm/pip resolver, no dist-tags, no ranges, no platform-specific
    resolution. Only npm lock v1–v3 and hash-pinned requirements are supported; a requirements file
    is never a complete closure.
26. **Same-user store/policy/plan/journal tampering is not prevented.** Digests and re-verification
    narrow the window; they do not stop a user who can rewrite all evidence and recompute digests.
27. **MCP integration is absent.** The gateway cannot detect or mediate a package install performed
    through an arbitrary upstream tool. No name/description/substring heuristics are used.
28. **Coverage is below target.** 78.6% overall; registry 43.5%, installer 60.9%, CLI 64.7%,
    supplypolicy 72.1%, artifact 74.1% package-local. No files were excluded to inflate numbers.
29. **Scanner matrix is incomplete.** govulncheck passed. gosec pinned version failed to build under
    the Go 1.27 toolchain; golangci-lint, gitleaks and osv-scanner were not installed. These are
    `NOT RUN`, not passed.
30. **Live registry behavior is unmeasured.** No stress or adversarial traffic was sent to public
    registries; cache hit ratio and concurrent retrieval throughput under real network conditions
    are not measured.
31. **Native Linux/macOS runtime is not verified.** Cross-compilation only.

## Mission 04 additions (identity, capabilities, approvals & revocation)

32. **Bearer capability model (not proof-of-possession).** Signed capability credentials (`kvc-*`) are short-lived, single-use, scope-bound bearer tokens; they do not bind a client hardware key or mTLS channel certificate, and possession inside the same OS trust domain suffices until expiry, revocation, or consumption.
33. **Local software key storage (no TPM/HSM/DPAPI hardware sealing).** Ed25519 private seeds are written to owner-only (`0600`) files; Windows permission bits are non-authoritative compared to POSIX/Linux permissions and `CONFINED` Landlock boundaries.
34. **Local revocation & monotonic clock floor limits.** `revocations.json` and `clock-floor.json` protect against non-admin replay and backward clock skew (>5s); a privileged host attacker with direct disk write access can modify store files or rewrite untracked chains.
35. **No remote IdP/OIDC/Passkey/WebAuthn or multi-approver threshold quorum.** Human approval decisions rely on non-self local operator identities via CLI/store APIs.
36. **`REQUIRE_APPROVAL` item #6 above is now superseded by Mission 04.** Rules with `REQUIRE_APPROVAL` create durable `PENDING` requests and fail closed until an independent operator approves an exact single-use grant; in `MONITOR` mode, approval rules still never grant enforced approval tokens.

## Mission 05 & 06 additions & resolved gaps

37. **Item #18 & #29 static scanner gap is partially closed:** `govulncheck` (`v1.1.4`), `gosec` (`v2.30.0`), and `actionlint` (`v1.7.12`) all ran locally and cleanly (`0` unmitigated HIGH findings). `gitleaks` is wired in `.github/workflows/ci.yml` while local secret hygiene used regex scanning (`0` hits).
38. **Item #22 real offline `pip`/`npm` gap closed on Windows; native Linux CI wired:** `TestRealPipInstall_VerifiedOfflineWheel` (`pip 26.2.1`) and `TestRealNPMInstall_OfflineAndIgnoreScripts` (`npm 11.11.0`) pass end-to-end on Windows; WSL2 `docker-desktop` lacks native Linux Python/Node ELFs, so native Linux confined real-installer gates execute on GitHub Actions `ubuntu-latest`.
39. **Item #23 SLSA v1.x / PEP 740 gap partially closed:** Canonical SLSA v1.x predicate inspection and PEP 740 bundle unwrapping exist, while unrooted Fulcio/Rekor certificate-chain / CTLog / transparency inclusion verification remains fail-closed (`StatusUnsupported`) awaiting Mission 07 trust-root bundle distribution.
40. **Cgroups v2 delegated limits enforced on Linux when controllers exist:** Requires writable delegated `memory`, `pids`, and `cpu` controllers on cgroup v2 (`RequireCgroupV2=true` fails closed with `SANDBOX_DENIED_PLATFORM` otherwise).
41. **Remaining non-goals through `0.6.0-mission06`:** Streamable HTTP MCP listener (see [ADR-0020](../adr/ADR-0020-streamable-http-feasibility.md)), Windows/macOS native kernel sandboxing, HSM/TPM hardware key sealing, and release binaries/git tags (deferred to Mission 07).

