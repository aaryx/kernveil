# Key Management Contract (Mission 04)

## 1. Key Lifecycle States
- `ACTIVE`: Currently preferred signing key for its `issuer`; valid for both signing and verification.
- `ROTATED`: Superseded key retained in `keyring.json` ONLY when rotated with `revokePrevious=false`; **never** valid for new signing and rejected for capability token verification (`allowRotated=false`), permitting historical verification checks only when callers explicitly opt in.
- `REVOKED`: Permanently disabled for all signing AND verification (`ErrKeyRevoked`), even for previously signed unexpired tokens or sessions.

## 2. Storage Separation & Host Containment
- `keyring.json` stores public records only (`public_key_b64`, `key_id`, `issuer`, `status`, timestamps).
- Private Ed25519 seeds live only in `keys/<key_id>.key.json` created exclusively via `O_CREATE|O_EXCL` (`0600`).
- External verifier public keys may be added via `RegisterTrustedPublicKey` (`HasPrivateKey = false`), preventing local `Sign` calls for external issuers.
- `sandbox.ValidateHostContext` rejects any `CONFINED` profile granting read or write access overlapping `IdentityDir` or `ApprovalDir`.
