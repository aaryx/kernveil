# KERNVEIL Provenance Verification Evidence (Mission 06)

**Mission:** 06 (M06-021 Provenance & Attestation Hardening)  
**Verified Package:** `internal/provenance` (`go test -race`)

---

## Verification Summary

- **Keyed DSSE / in-toto Ed25519:** Verified positive signing, subject strongest-digest matching (`sha512` > `sha256` > `sha1`), predicate type allowlist, builder ID allowlist (`runDetails.builder.id` + `externalParameters.builderId`), and negative rejections (absent, malformed, wrong signer, invalid signature, subject mismatch, disallowed repo).
- **PEP 740 Attestation Bundles (`VerifyBundle`):** Verified unwrapping and policy enforcement across `publisher.repository` + SLSA v1 workflow repository claims (`TestPEP740AndSLSAV1Bundles`).
- **Sigstore Fulcio/Rekor Bundles:** Verified strict fail-closed `PROVENANCE_VERIFIER_UNSUPPORTED` classification (plus subject-digest spoofing detection as `PROVENANCE_SUBJECT_MISMATCH`), with zero runtime dependency bloat (`0` external Go modules added).
