# Adversarial Vulnerability Analysis (Phase 5)

Adapted from Trail of Bits' `differential-review/adversarial.md` (CC-BY-SA-4.0). See `ATTRIBUTION.md` and `LICENSE`.

## 1. Define the Concrete Attacker Model

Specify for each HIGH-risk change:
- **WHO:** Untrusted coding agent / prompt-injected payload, malicious MCP server, malicious package publisher, compromised dependency, same-user local process, or network MitM (explicitly note kernel/root compromise is outside userspace sandbox scope unless stated otherwise).
- **ACCESS:** Exact interface reachable by that actor (MCP JSON-RPC message, tool schema/output, CLI args, workspace file/symlink, registry HTTP response, env var).
- **GOAL:** Policy bypass, sandbox/root escape, confused-deputy execution, audit tampering/suppression, credential exfiltration, or resource exhaustion.

## 2. Construct Concrete Attack Vector

Document:
- **Entry point:** Exact exported/reachable function or protocol message.
- **Preconditions:** Exact state, config, or timing required (distinguish always-reachable from race-window or misconfiguration-dependent).
- **Step-by-step exploit sequence:** Concrete inputs and observed code path through the modified lines.
- **Concrete impact:** Specific invariant violated (never vague "could cause issues").

## 3. Rate Realistic Exploitability

- **EASY:** Reachable directly via untrusted input (agent/MCP/registry/workspace file) with default config and no special timing.
- **MEDIUM:** Requires specific non-default configuration, multi-step interaction, or narrow race window.
- **HARD:** Requires elevated local privileges or unlikely preconditions.

## 4. Finding Report Structure

For each confirmed finding, report:
- **Severity & Exploitability**
- **Location:** `path/to/file.go:line` (and commit SHA if applicable)
- **Blast Radius & Test Coverage Status**
- **Historical Context:** Prior commit rationale if a guard was removed or altered
- **Attacker Model & Step-by-Step Exploit Scenario**
- **Broken Invariant**
- **Concrete Remediation & Regression Test Requirement**

Separate confirmed vulnerabilities from speculative concerns or unverified assumptions.
