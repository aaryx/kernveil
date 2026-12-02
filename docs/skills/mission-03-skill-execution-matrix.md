# Mission 03 Skill Execution Matrix

Question this document answers: for each skill in `D:\Project\Skills`, could KERNVEIL's confined
runtime actually execute it, and under what grants? It records what is knowable from the skill
packages and what was measured. `D:\Project\Skills` was read-only throughout Mission 03.

## 1. Method

1. Enumerated the skills with a `SKILL.md` (20 skills, 45 files; `scripts/skills/verify.ps1` PASS,
   unchanged from Mission 02).
2. Classified each skill by the runtime it declares or implies: Markdown instructions only, or a
   PowerShell/Node/Playwright tool that executes.
3. Compared that against what the confined runtime can execute: `linux/amd64` only, with an explicit
   executable allowlist, Landlock file grants, no network, no `/proc`.

## 2. Matrix

All 20 skills are instruction packages (Markdown plus optional assets) whose execution happens in the
agent or a Windows shell, not in a process KERNVEIL launches. Their common classification is therefore
the same, and the per-skill differences are about what an executing tool would need.

| Skill | Kind | Runs under CONFINED today? | Why / required grants |
| --- | --- | --- | --- |
| `animate`, `animate-expo`, `animation-performance`, `animation-vocabulary`, `choreograph`, `find-animation-opportunities`, `improve-animations`, `remove-animations`, `review-animations` | instructions | No (nothing to execute) | If a tool were added it would need workspace read/write and the project's Node runtime; no network for package install |
| `apple-design`, `emil-design-eng`, `brand`, `design`, `design-system`, `impeccable`, `break-ui`, `taste-skill`, `ui-styling`, `ui-ux-pro-max`, `unslop` | instructions + assets | No (nothing to execute) | Read-only access to the skill directory and the workspace |
| `pick-ui-library`, `awesome-design-md` | instructions, reference lists | No (nothing to execute) | Read-only workspace; network would be needed to fetch references, which CONFINED forbids |
| `gestures`, `prototype`, `mobile-native` | instructions, may drive device/preview tooling | No | Requires host tooling outside the Linux boundary |
| `banner-design`, `slides` | instructions + image/asset generation | No | Image tooling is not present inside the boundary; asset writes need a writable root |
| `playwright-cli` | instructions that drive a browser tool | No | Requires a browser and Node runtime on the host; a confined browser launch is not implemented |

Every entry says "No" for one of two distinct reasons, and they must not be conflated:

- **Nothing to execute.** The skill is text; confinement is irrelevant until an agent or a tool acts
  on it. Reading it under a read-only grant is possible in principle, not a kernel question.
- **Runtime absent.** A PowerShell/Node/browser toolchain does not exist inside the evidenced Linux
  boundary. This is an environment fact, not a claim that confinement blocks it inherently.

## 3. What was measured

- `scripts/skills/verify.ps1`: PASS, 20 skills, 45 files, strict local frontmatter profile.
- Reading a skill file from a confined workload: covered indirectly by the filesystem tests — a file
  outside every granted root is denied, and a granted root is readable. No skill-specific confined run
  was performed, because no skill ships a Linux-executable tool to run.

## 4. Consequences for Mission 04

- Confined execution of skill tooling needs a runtime image that contains the toolchain (Node/Python)
  and a profile that grants it read/exec roots plus a writable scratch root. None of that exists yet.
- Any skill that needs network (package installs, reference fetches) cannot run in a `network:
  disabled` profile; that is a product decision to make explicitly, not a gap to patch silently.
- The skills are unchanged and verified; nothing in Mission 03 modified `D:\Project\Skills`.
