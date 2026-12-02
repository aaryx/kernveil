# Contributing to KERNVEIL

1. Read [AGENTS.md](AGENTS.md) and [docs/skills/skill-routing.md](docs/skills/skill-routing.md).
2. Run skill integrity verification before using workspace skills:
   ```powershell
   powershell -NoProfile -File scripts/skills/verify.ps1
   ```
3. Follow the project's non-negotiable invariants:
   - Zero runtime ML/LLM/embeddings/vector-DB/inference dependencies.
   - Deterministic default-deny authorization and fail-closed error handling.
   - Red-Green-Refactor testing with positive and negative security cases (`gofmt`, `go vet`, `go test -race`).
   - Honest scope and limitation claims backed by command evidence.
4. Keep `.agents/skills/` separate from product Go code; third-party skills retain their upstream `LICENSE` and `ATTRIBUTION.md`.
