# KERNVEIL Mission 06 Handoff

**From:** Mission 05 (`0.5.0-mission05`)  
**Prerequisite State:** All Windows `-race` tests (`39` packages + `cmd/kernveil`), `govulncheck ./...`, `20`-skill integrity manifest, `11/11` M05 + `10/10` M04 security mutations, and WSL2 kernel/FIFO/symlink/lock gates verified green.

---

## Remaining Open & Deferred Workstreams

1. **Cryptographic Provenance & Supply-Chain Real-World Enforcement:**
   - Replace stubbed `UnsupportedProvider` default in `internal/provenance` with real Sigstore/Cosign/Fulcio/Rekor bundle and SLSA v1.x provenance verification (`go.mod` dependency trade-off decision required).
   - Execute real upstream `pip` and `npm` installations under Linux `CONFINED` sandbox on Ubuntu/Debian runner.
2. **Kernel Resource Quotas & Network Egress Hardening (`internal/sandbox`):**
   - Implement enforced cgroups v2 memory/PIDs/CPU quotas (replacing probe-only readiness).
   - Add fine-grained network egress mediation (beyond full network-namespace isolation) and seccomp profile coverage expansion.
3. **Hardware Custody & Non-Local Checkpoint Transport:**
   - Wire optional TPM2/PKCS#11/OS keychain sealing for `keyring` private seeds (`PurposeCapability`, `PurposeCheckpoint`, `PurposeEvidence`).
   - Add authenticated remote/WORM export sink for `checkpoint` manifests so checkpoints do not reside solely on local operator storage.
4. **Additional Static/Secret Scanners & Coverage Elevation:**
   - Add pinned CI/local runner support for `gosec` (`v2.29+`) and `gitleaks` (`v8.30+`) alongside `govulncheck`.
   - Continue covering defensive error branches in `safefs`, `checkpoint`, `recovery`, and `sandbox` toward `85%+` / `90%+`.
