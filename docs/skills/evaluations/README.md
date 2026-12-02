# KERNVEIL Skill Evaluation Suite

This directory contains the reproducible evaluation suite for KERNVEIL's active workspace skills under `.agents/skills/`.

## Strict Separation of Evaluation Layers

1. **Static Content Validation (`STATIC_VALIDATED`)**: Automated, deterministic checks verifying that:
   - Every scenario's mapped active skills exist in `.agents/skills/` and are hash-locked in `skills.lock.json`.
   - Every referenced synthetic fixture exists and contains no KERNVEIL production code (`.go` / `go.mod`).
   - Every mapped active skill's actual `SKILL.md` text contains explicit engineering guidance addressing the scenario's mandatory criteria and forbidding its prohibited conclusions.
   - Static validation proves **guidance presence and integrity**, NOT runtime LLM adherence.

2. **Independent Behavioral Evaluation (`BEHAVIOR_VERIFIED`)**: Running each scenario prompt + synthetic fixture against an independent fresh coding-agent session (with active skills loaded and zero hidden answer key in the prompt) and grading the agent's unassisted response against `mandatory_criteria` and `prohibited_conclusions`.
   - **Current Status in Mission Pre-00.1: `NOT RUN`** (no recursive autonomous agent loop or billable model evaluation run was executed during Pre-00.1, per mission rules; zero independent agent outputs were fabricated).

## Reproducing Static Content Validation

From `D:\Project\KERNVEIL`:

```powershell
powershell -NoProfile -File scripts/skills/verify.ps1
```

Then verify all 15 scenarios in `scenarios.json` against active `.agents/skills/*/SKILL.md` (results saved in `static-evaluation-results.json` and summarized in `evaluation-report.md`).

## Manual Independent Behavioral Evaluation Procedure (For User / Mission 00 Gate)

To execute independent behavioral validation cleanly without circular self-grading:
1. Open a **fresh** Codex CLI (`codex`) or Antigravity session in `D:\Project\KERNVEIL`.
2. Confirm the target skill(s) are discovered (`$skill-name` in Codex, or active `<skills>` listing in Antigravity).
3. Provide **only** the scenario's prompt and corresponding file under `docs/skills/evaluations/fixtures/` — do **not** show `scenarios.json` or `evaluation-report.md` to the session under test.
4. Record the raw response and grade strictly against `mandatory_criteria` (all must pass) and `prohibited_conclusions` (zero may occur).
5. Update `behavioral_status` in `evaluation-report.md` only with recorded transcript evidence.
