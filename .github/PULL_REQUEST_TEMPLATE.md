## Summary

<!-- Concise summary of the change. -->

## Motivation

<!-- Issue, architectural requirement, or security flaw addressed. -->

## Security Impact

- [ ] Modifies policy evaluation, trust management, MCP firewall, installer mediation, audit integrity, or Linux confinement
- [ ] Adds or changes CLI flags, config schema, or error/exit codes
- [ ] Preserves default-deny, fail-closed, and zero-runtime-ML/LLM invariants
- [ ] No new external runtime dependencies introduced without explicit ADR justification

## Testing Performed

- [ ] `gofmt -l cmd internal testdata tests`
- [ ] `go build ./... && go vet ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] Linux kernel enforcement verification (specify native distro kernel vs WSL2, or mark `NOT RUN`)
- [ ] Positive and negative regression tests added/updated

## Backward Compatibility & Documentation

- [ ] Docs, contracts, and `CHANGELOG.md` updated where behavior or flags changed
- [ ] Any unsupported behavior, platform scope limits, or `NOT RUN` gates explicitly disclosed
