# Pilot Diagnostics & Feedback Collection Guide

Use this checklist when collecting sanitized feedback during an opt-in pilot. **Never submit secrets, API keys, `.env` contents, private Ed25519 keys (`keys/*.key.json`), raw workspace files, or proprietary schemas.**

---

## 1. Safe Sanitized Diagnostics Bundle

Collect only non-sensitive environment & verification outputs:

1. Build & capability summary:
   ```bash
   kernveil version --json
   kernveil doctor --json
   kernveil sandbox doctor --json
   ```
2. Kernel / container context (Linux hosts only):
   - Output of `uname -r`, `/etc/os-release` (`PRETTY_NAME`), and root vs non-root execution user (`id -u`).
3. Audit integrity check (do **not** attach raw unredacted logs unless scrubbed):
   ```bash
   kernveil audit verify --audit <audit.jsonl> --json
   ```
4. Client software & transport shape (e.g., `codex-cli 0.172.0` stdio, `Claude Desktop`, etc.).

---

## 2. Structured Pilot Feedback Template

- **Host OS / Arch / Kernel:** `...`
- **Mode Tested (`GATEWAY` / `CONFINED`):** `...`
- **Client / Upstream Server:** `...`
- **Commands Run & Exit Codes:** `...`
- **Expected vs Observed Behavior:** `...`
- **Friction / Error-Message Clarity Notes:** `...`
- **Confirmed Zero Sensitive Credentials Attached (`[ ] Yes`):**
