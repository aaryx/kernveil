# Artifact Integrity Contract

Implementation: `internal/artifact` (tests `artifact_test.go`, `FuzzParseDigest`, `FuzzVerifyReader`).

## 1. Digest model

`artifact.Digest` is `{Algorithm, Hex}` with a canonical string `algorithm:hex`. Accepted algorithms
are SHA-256 and SHA-512; anything else is rejected (`unsupported digest algorithm`). Parsing accepts:

- `sha256:<64 hex>`, `sha512:<128 hex>` (`ParseDigest`);
- SRI strings `sha256-<base64>` / `sha512-<base64>`, multiple space-separated tokens allowed
  (`ParseSRI`), as used by npm `integrity`;
- repeated `--sha256`/`--sha512`/`--sri` CLI flags.

Malformed hex, wrong length, empty algorithm, unknown algorithm, or invalid base64 are errors — a
digest never becomes "best effort".

## 2. Verification

`VerifyReader` streams the content once through every declared digest's hasher (no full-file
buffering), enforces an optional expected size, and returns all computed digests plus the strongest
matching one (`sha512` outranks `sha256`). `VerifyFile` opens the file and delegates. Verification
succeeds only when **every** declared digest matches; a single mismatch fails even if another
algorithm matches.

## 3. Content-addressed store

`Store.Put` verifies the stream while writing to a temporary file, then publishes at a path derived
from the strong digest under a 0700 root. `Store.Verify(d)` re-reads and re-hashes the stored bytes;
`Store.OpenVerified(d)` returns a handle only after re-verification. A store miss or modification
after storage fails the install path (`INSTALL_DENIED_ARTIFACT`), not the reverse.

## 4. Fetching

`Fetcher` requires HTTPS (HTTP only when explicitly enabled for local tests), an allowed-host list,
no credentials in the URL, and same-host redirects; it bounds response size and time, and hashes
while downloading into the store. A registry-supplied URL is never followed to an unlisted host.

## 5. Binding and limits

An artifact is usable only when the digest KERNVEIL computed equals a digest the registry declared
for that exact package/version/filename. Registry `ArtifactsError` (version endpoint unavailable)
is recorded as a gap and cannot authorize. Artifact size and response size are bounded.

## 6. What is not claimed

- A matching digest proves byte identity with *some* declared source, not that the bytes are safe.
- The store is not protected against a same-user attacker who rewrites it after verification; the
  installer re-verifies immediately before dispatch, narrowing but not eliminating that window.
- Signatures/provenance are separate (see `provenance-verification-contract.md`).
