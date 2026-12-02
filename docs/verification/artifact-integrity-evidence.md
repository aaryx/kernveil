# Artifact Integrity Evidence

Package: `internal/artifact`. Command: `go test -count=1 ./internal/artifact` → **PASS**, 74.1%
package-local coverage.

## Tests executed

| Test | Property established |
| --- | --- |
| `TestDigestParsing` | sha256/sha512 hex accepted; wrong length, bad hex, unknown algorithm rejected |
| `TestSRIParsingAndStrongestWins` | npm SRI multi-token parsing; sha512 preferred over sha256 |
| `TestVerifyReaderEnforcesIntegrityAndBounds` | correct digest verifies; mismatch, truncation, size mismatch fail |
| `TestVerifyReaderPropagatesReadErrors` | read failure surfaces, no partial success |
| `TestContentAddressedStore` | Put verifies then stores; Verify re-hashes; missing/modified rejected |
| `TestFetcherRestrictsTransportAndHosts` | HTTPS required; non-allowlisted host rejected; redirect to other host rejected; size/time bounded |

Fuzz: `FuzzParseDigest` 289,407 executions; `FuzzVerifyReader` 503,193 executions; 0 crashes.

## Measurements

- SHA-256 streaming verification: **1,815.75 MB/s** (10 MiB payload), 11 allocs/op, 33.5 KB/op.
- Artifact is never fully buffered for hashing; the store writes and hashes in one pass.

## Failure behavior

- `ARTIFACT_MISSING` when no artifact metadata exists.
- `ARTIFACT_DIGEST_MISMATCH` when no declared digest matches the computed content address.
- Installer independently re-verifies each artifact from the store before dispatch; a store miss or
  modification returns `INSTALL_DENIED_ARTIFACT` and no child process runs (mutation M02-10).

## Limitations

- Same-user store rewrite after verification is not prevented (documented).
- No signature verification here; provenance is separate.
- Only SHA-256/SHA-512 are supported; other algorithms are rejected rather than ignored.
