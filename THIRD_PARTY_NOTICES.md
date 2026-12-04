# Third-Party Notices and Attribution

KERNVEIL's Go codebase (`cmd/`, `internal/`, `tests/`, `testdata/`, `configs/`), build/verification scripts, and original documentation are licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

The Apache-2.0 license does **not** override or replace upstream licenses on third-party engineering skills, adaptations, or archived research snapshots included in this repository. Each third-party component retains its original license and attribution notices below.

---

## 1. Active Workspace Skills (`.agents/skills/`)

The 13 original `kernveil-*` skills under `.agents/skills/` are project-original under Apache-2.0. The remaining 7 adapted third-party engineering skills preserve their respective upstream licenses and per-skill `LICENSE` + `ATTRIBUTION.md` files:

| Skill Identifier | Upstream Repository | Pinned Commit | License | Notice Location |
|---|---|---|---|---|
| `golang-concurrency` | `https://github.com/samber/cc-skills-golang` | `d68d80aec298e1b74b37c2a472c002b5217248b3` | MIT | `.agents/skills/golang-concurrency/LICENSE`, `.agents/skills/golang-concurrency/ATTRIBUTION.md` |
| `golang-context` | `https://github.com/samber/cc-skills-golang` | `d68d80aec298e1b74b37c2a472c002b5217248b3` | MIT | `.agents/skills/golang-context/LICENSE`, `.agents/skills/golang-context/ATTRIBUTION.md` |
| `differential-review` | `https://github.com/trailofbits/skills` | `149d7b21f4067765b82e67029730b42d228ef4b4` | CC-BY-SA-4.0 | `.agents/skills/differential-review/LICENSE`, `.agents/skills/differential-review/ATTRIBUTION.md` |
| `property-based-testing` | `https://github.com/trailofbits/skills` | `149d7b21f4067765b82e67029730b42d228ef4b4` | CC-BY-SA-4.0 | `.agents/skills/property-based-testing/LICENSE`, `.agents/skills/property-based-testing/ATTRIBUTION.md` |
| `systematic-debugging` | `https://github.com/obra/superpowers` | `22f0b463e7a5e579904dd6211a520321035526f7` | MIT | `.agents/skills/systematic-debugging/LICENSE`, `.agents/skills/systematic-debugging/ATTRIBUTION.md` |
| `test-driven-development` | `https://github.com/obra/superpowers` | `22f0b463e7a5e579904dd6211a520321035526f7` | MIT | `.agents/skills/test-driven-development/LICENSE`, `.agents/skills/test-driven-development/ATTRIBUTION.md` |
| `verification-before-completion` | `https://github.com/obra/superpowers` | `22f0b463e7a5e579904dd6211a520321035526f7` | MIT | `.agents/skills/verification-before-completion/LICENSE`, `.agents/skills/verification-before-completion/ATTRIBUTION.md` |

---

## 2. Historical Skill Research Evidence (`docs/skills/research-evidence/`)

`docs/skills/research-evidence/` contains read-only Pre-00 snapshot metadata, upstream license copies (`LICENSE`), and reference excerpts collected solely as engineering audit evidence during skill evaluation. Those snapshots remain governed by their respective upstream authors and licenses recorded in each subdirectory entry (for example `trailofbits--skills--LICENSE`, `obra--superpowers--LICENSE`, `anchore--syft--LICENSE`, `agentskills--agentskills--LICENSE`) and are never compiled into or distributed as Go runtime dependencies.

---

## 3. Go Runtime Dependencies

With [ADR-0023](docs/adr/ADR-0023-rooted-sigstore-verification.md), `cmd/kernveil` adopts `github.com/sigstore/sigstore-go@v1.4.1` (Apache-2.0) and its transitive verification libraries solely for offline/rooted Fulcio, SCT, and Rekor bundle provenance verification (`internal/provenance`). KERNVEIL retains **zero** runtime ML/LLM/embeddings/vector-DB/cloud-control-plane dependencies.

The compiled binary (`go list -deps ./cmd/kernveil`) links permissively licensed Go ecosystem modules (Apache-2.0, MIT, BSD-3-Clause, BSD-2-Clause) including:
- `github.com/sigstore/sigstore-go@v1.4.1` & `sigstore` / `rekor` / `rekor-tiles/v2` / `timestamp-authority/v2` / `protobuf-specs` (Apache-2.0)
- `github.com/in-toto/attestation@v1.2.0` & `in-toto-golang@v0.11.0` (Apache-2.0)
- `github.com/google/certificate-transparency-go@v1.4.0`, `go-containerregistry@v0.22.1`, `go-tuf/v2@v2.4.2` (Apache-2.0 / MIT)
- `github.com/cyberphone/json-canonicalization`, `go-securesystemslib`, `digitorus/{pkcs7,timestamp}`, `filippo.io/edwards25519` (Apache-2.0 / MIT / BSD-3-Clause)
- `golang.org/x/{crypto,mod,net,sync,sys,term,text}`, `google.golang.org/{grpc,protobuf,genproto}`, `go.opentelemetry.io/otel` (BSD-3-Clause / Apache-2.0)

Verify module integrity and vulnerability status at any time with:
```bash
go mod verify
govulncheck ./...
```
