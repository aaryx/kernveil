# Mission 03 CLI Acceptance

Transcript: `.tools/evidence/mission03-cli-acceptance.log` (produced by a scripted run on
`6.6.87.2-microsoft-standard-WSL2`, `linux/amd64`). Exit codes below are the invocation's real status;
earlier drafts piped through `head`, which hid the status, so the script now captures it before
display.

## 1. Linux results

| Command | Result | Exit |
| --- | --- | --- |
| `sandbox doctor --json` | `confined_supported: true`, Landlock ABI 3, all six namespaces true, cgroup v2 delegated, `wsl: true` | 0 |
| `sandbox init` | creates strict profile, prints digest | 0 |
| `sandbox init` (again, same output path) | `error: /tmp/ac.json already exists (use --force to overwrite)` | 2 |
| `sandbox validate` (good) | `VALID: ... digest=…` | 0 |
| `sandbox validate` (read root `/`) | `INVALID ... "/" is too broad for a confined profile` | 2 |
| `sandbox validate` (duplicate key) | `INVALID ... duplicate key "schema_version"` | 2 |
| `sandbox validate` (unknown field) | `INVALID ... unknown field` | 2 |
| `sandbox explain` | lists grants, thirteen enforced controls, platform availability | 0 |
| `run` allowed workload | `state=COMPLETED exit=0 left_after=0` | 0 |
| `run` write outside write roots | workload exits 1; no host file created | 1 |
| `run` read outside read roots (`/etc/shadow`) | workload exits 1 | 1 |
| `run` executable outside allowlist (copy of the same binary at `/tmp/ac/otherbin`) | denied before dispatch | 3 |
| `run` unwritable audit journal (`/proc/...`) | refused before dispatch | 3 |
| `run` missing profile | `open ...: no such file` | 2 |
| `session list` / `session inspect` | records present, evidence included | 0 |
| `session stop` on a completed session | refused | 3 |
| `audit verify` | `Valid: true`, chain from genesis | 0 |
| `audit verify` on a journal with a deleted record | verification failure | 4 |
| host view of confined output | `-rw-r--r-- 1 65534 65534 ok.txt` (credential drop visible) | — |

Two behaviours are worth naming because they look like failures and are not:

- A workload whose own `write` was denied exits `1` (its own status). The denial is proven by the
  attempt's failure and by the absence of the file, not by KERNVEIL rewriting the exit code. Exit `3`
  means KERNVEIL refused to dispatch at all.
- `/bin/echo` runs without being listed, because it is a symlink to the authorised `/bin/busybox`.
  This is the documented multi-call limitation; the acceptance case uses an unrelated copy of the
  same binary to show that unauthorised objects are refused.

## 2. Windows results (fail-closed)

| Command | Result | Exit |
| --- | --- | --- |
| `sandbox doctor --json` | `goos: windows`, `confined_supported: false`, every kernel control false | 0 |
| `sandbox validate` (profile kept portable) | VALID with the same digest as on Linux | 0 |
| `sandbox init --writable <abs> --executable C:/Windows/System32/cmd.exe` | refused: executable outside permitted exec roots | 2 |
| `run --profile <valid> -- cmd.exe /c echo hi` | `CONFINED mode is not supported on windows/amd64: missing: linux/amd64 kernel enforcement backend (no silent downgrade to GATEWAY/MONITOR)` | 2 |

Refusing to generate a Windows profile is the intended outcome: the generator only emits profiles it
could enforce, and there is no Windows backend.

## 3. Defects found by acceptance

- `--writable` given with forward slashes was rejected as "outside the workspace" (Windows path
  comparison used `/` and case-sensitive prefixes). Fixed in `underAny`/`comparablePath`.
- The audit journal path's parent directory was created silently, so an unwritable *parent* was not
  tested; the acceptance case now targets a read-only filesystem (`/proc`).

## 4. Not covered

- Real `pip`/`npm` mediation (no Python or Node in the evidenced distro).
- Interactive terminal attach (not implemented).
- MCP gateway confinement through `proxy --profile` (not implemented in Mission 03).
