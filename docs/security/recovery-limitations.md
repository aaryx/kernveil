# KERNVEIL Recovery Limitations & Non-Recoverable Side Effects

KERNVEIL does **not** claim universal rollback. Honest forensic and operational boundaries:

| Category | Recoverable by KERNVEIL? | Reason |
| :--- | :--- | :--- |
| Regular files & directories inside enrolled `TargetRoot` (captured pre-exec) | **Yes** (within plan conflict/quota rules) | Content-addressed blobs + `os.Root` atomic rename recovery + post-state digest verification. |
| Files edited by a user/other process after plan creation | **No (Blocked as Conflict)** | Refuses blind overwrite (`ErrConflict`) to protect independent work. |
| Symlinks, FIFOs, sockets, device files, Windows reparse points | **No (`MANUAL_INTERVENTION_REQUIRED`)** | Never followed or blindly overwritten (`os.Root` + `Lstat` refusal). |
| Hard-linked external aliases (`st_nlink > 1` on Unix) | **Partial** | Atomic rename breaks the target link entry rather than overwriting aliased paths outside root. |
| External HTTP/API calls, webhooks, remote MCP writes | **No** | Irreversible outside host OS / enrolled local directory. |
| Disclosed secrets or credentials transmitted out of process | **No** | Must be rotated/revoked; cannot be recalled via filesystem rollback. |
| Changes outside enrolled snapshot root (OS settings, `/etc`, registries, global packages) | **No** | Outside snapshot scope; use container/VM isolation or host backups. |
