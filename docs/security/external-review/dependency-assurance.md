# Dependency Assurance & Compiled Module Closure (`M081-013`)

**Module:** `github.com/aaryx/kernveil`  
**Go Directive / Toolchain:** `go 1.27.0` / `go1.27.4` (`CGO_ENABLED=0` production binaries)  
**Verification Commands:** `go mod verify`, `go list -m all`, `go mod graph`, `go list -deps ./cmd/kernveil ./cmd/kernveil-release`, `govulncheck@v1.10.0 -scan=symbol ./...`

---

## 1. Historical Claim Retirement

Prior to Mission 08 (`ADR-0023`), KERNVEIL carried zero external Go modules. With the introduction of rooted runtime Sigstore verification (`internal/provenance`), KERNVEIL intentionally depends on `github.com/sigstore/sigstore-go@v1.4.1` and `google.golang.org/protobuf@v1.36.12`. Historical zero-external-module notes in Mission 02–07 sections of `mission-state.md` apply strictly to those earlier milestones and are retired for current builds.

KERNVEIL preserves **zero** runtime ML, LLM, embedding, vector-database, or mandatory cloud-control-plane dependencies (enforced in both `scripts/dev/verify.ps1` and `.github/workflows/{ci,release}.yml`).

---

## 2. Direct vs Compiled vs MVS Module Graph

Go's Minimal Version Selection (`go list -m all`) includes modules referenced only by upstream test suites or unused subpackages (for example KMS/cloud-storage subpackages in `github.com/sigstore/sigstore` and `go-containerregistry`). None of `cloud.google.com/go/*`, `github.com/aws/aws-sdk-go*`, or `github.com/Azure/azure-sdk-for-go/*` are compiled into KERNVEIL executables.

| Scope | Count | Evidence Command | Security Relevance |
|---|---:|---|---|
| Direct `go.mod` dependencies | `2` | `go.mod` `require` block | `github.com/sigstore/sigstore-go v1.4.1`, `google.golang.org/protobuf v1.36.12` |
| Compiled external Go modules (`cmd/kernveil` + `cmd/kernveil-release`) | `68` | `go list -deps -f '{{if and .Module (not .Module.Main)}}{{.Module.Path}} {{.Module.Version}}{{end}}' ./cmd/kernveil ./cmd/kernveil-release \| sort -u` | Linked into shipped binaries; subject to symbol-level `govulncheck` and license verification |
| Full MVS module graph (`go list -m all`) | `322` | `go list -m all` | Uncompiled transitive test/KMS graph edges pinned in `go.sum` (`go mod verify` -> `all modules verified`) |

---

## 3. Necessary Cryptographic vs Support Transitive Dependencies

### Necessary Cryptographic, Transparency & Attestation Dependencies
- **Sigstore Bundle, Fulcio, TSA & Rekor Verification:** `github.com/sigstore/sigstore-go@v1.4.1`, `github.com/sigstore/sigstore@v1.11.4`, `github.com/sigstore/protobuf-specs@v0.5.3-0.20261112181914-a84bc5ff572a`, `github.com/sigstore/rekor@v1.6.1`, `github.com/sigstore/rekor-tiles/v2@v2.4.2`, `github.com/sigstore/timestamp-authority/v2@v2.2.0` (`Apache-2.0`).
- **TUF Trust-Root Metadata & Merkle/CT Proofs:** `github.com/theupdateframework/go-tuf/v2@v2.4.2`, `github.com/google/certificate-transparency-go@v1.4.0`, `github.com/transparency-dev/merkle@v0.0.2`, `github.com/transparency-dev/formats@v0.1.1` (`Apache-2.0`).
- **DSSE, SLSA & in-toto Attestations:** `github.com/in-toto/attestation@v1.2.0`, `github.com/in-toto/in-toto-golang@v0.11.0`, `github.com/secure-systems-lab/go-securesystemslib@v0.11.1`, `github.com/cyberphone/json-canonicalization@v0.0.0-20241213102144-19d51d7fe467` (`Apache-2.0` / `MIT`).
- **Low-Level Signature, RFC 3161 & PKCS Primitives:** `filippo.io/edwards25519@v1.2.0` (`BSD-3-Clause`), `golang.org/x/crypto@v0.59.0` (`BSD-3-Clause`), `github.com/digitorus/pkcs7` (`MIT`), `github.com/digitorus/timestamp` (`BSD-2-Clause`), `github.com/youmark/pkcs8` (`MIT`).

### Non-Cryptographic Transitive Support Libraries
- **OpenAPI / Protobuf / Transport Client Bindings (pulled by `sigstore/rekor` & `protobuf-specs`):** `google.golang.org/protobuf@v1.36.12`, `google.golang.org/grpc@v1.85.0`, `google.golang.org/genproto/*`, `github.com/grpc-ecosystem/grpc-gateway/v2@v2.33.0`, `github.com/go-openapi/*`, `go.yaml.in/yaml/v3@v3.0.5`, `github.com/go-viper/mapstructure/v2@v2.5.0`. Note: KERNVEIL invokes `sigstore-go` purely in offline bundle verification mode (`verify.NewVerifier` over local `TrustRootStore` material) and never dials live Rekor/Fulcio/gRPC endpoints during runtime verification.
- **No-Op Telemetry / Logging Interfaces (pulled by `rekor` / `grpc`):** `go.opentelemetry.io/otel/*@v1.47.0` (API interfaces only; no exporter initialized), `github.com/go-logr/logr@v1.4.4`, `k8s.io/klog/v2@v2.140.0`.

---

## 4. License & Vulnerability Summary

Every compiled external module (`68/68`) was inspected directly against its upstream `LICENSE` file in the verified Go module cache (`0` `NOASSERTION`, `0` copyleft/GPL/LGPL/AGPL/SSPL):

| SPDX License | Compiled Module Count |
|---|---:|
| `Apache-2.0` | `48` |
| `BSD-3-Clause` | `11` |
| `MIT` | `7` |
| `BSD-2-Clause` | `2` |
| **Total** | **`68`** |

- **Known Vulnerabilities:** `0` symbol-level or module-level findings across both `GOOS=windows GOARCH=amd64` and `GOOS=linux GOARCH=amd64` (`govulncheck@v1.10.0`).
- **Committed Product SBOM Snapshots:**
  - CycloneDX 1.5: [sbom/kernveil-compiled-deps.cdx.json](sbom/kernveil-compiled-deps.cdx.json)
  - SPDX 2.3: [sbom/kernveil-compiled-deps.spdx.json](sbom/kernveil-compiled-deps.spdx.json)
  - Release Pipeline Source SBOMs: Generated on every release tag via pinned `anchore/sbom-action@v0.24.4` (`Syft`), signed with keyless Sigstore bundles, and bound by GitHub SLSA v1 provenance attestations.
