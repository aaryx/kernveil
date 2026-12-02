# Security Policy

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities in KERNVEIL (especially policy bypasses, MCP gateway escapes, supply-chain gatekeeper bypasses, or audit tampering).

Report security findings privately to the project maintainers with:
- Affected component and exact commit/version.
- Clear preconditions and trust-boundary assumptions.
- Minimal reproducible proof of concept (synthetic inputs only).

## Scope Notes (Mission 00)

- `GATEWAY` mode mediates MCP requests routed through `kernveil proxy`; actions taken by agents or servers outside `kernveil proxy` are outside `GATEWAY` confinement until `CONFINED` mode (Mission 03).
- Local audit hash chains provide tamper-evidence relative to genesis, not protection against an administrator capable of truncating or rewriting the local file without an external checkpoint (Mission 05).
