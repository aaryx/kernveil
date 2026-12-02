# Network Confinement Contract

Enforcement: `CLONE_NEWNET` with no interface configuration (loopback exists but is left down), plus
`/proc` denial so host network state is not readable. Verified on
`6.6.87.2-microsoft-standard-WSL2`.

## 1. Guaranteed properties

- The workload runs in a network namespace whose inode differs from the supervisor's (compared by the
  supervisor, required for attestation).
- The namespace contains only `lo`, and it is down: no address, no route, no DNS resolver, no veth to
  the host.
- A workload attempting a TCP connection to a supervisor-owned listener on `127.0.0.1` never reaches
  it. The test asserts both that the listener accepts nothing and that the namespaces differ.
- Host network state is not readable from inside, because `/proc` is not granted
  (`/proc/net/dev` is denied).
- No network capability is required, so a hostile workload cannot reconfigure the namespace's
  interfaces even if it gains uid 0 inside the user namespace.

## 2. Scope of the profile switch

`network` is `disabled` in every generated profile. The field is part of the model so a future
`enabled` mode can be introduced deliberately, but **no enabled mode is implemented**: a profile that
requests anything other than `disabled` is rejected by validation rather than silently accepted.

## 3. Not guaranteed

- **In-boundary policy.** Landlock ABI 3 has no network rights and no eBPF/nftables policy is
  installed. There is no per-address, per-port or per-protocol restriction inside the namespace;
  isolation comes from having nowhere to route.
- **Unix domain sockets.** Filesystem-backed sockets follow the filesystem contract; an abstract
  socket namespace is shared with the host (`CLONE_NEWNET` does not isolate abstract sockets in all
  kernels). Workloads that must not talk to host abstract sockets need an additional control, which
  is not implemented.
- **DNS.** No resolver is configured and none is reachable; a workload printing a DNS error is
  expected behaviour, not a policy decision.
- **Egress audit.** Blocked attempts are visible only through the workload's own failure and the
  session record; there is no packet log.

## 4. Verification points

- `TestNetworkNamespaceHasNoConnectivity` — host listener never reached, net namespace inode differs,
  `/proc/net/dev` denied.
- `docs/verification/mission-03-cli-acceptance.md` — a confined workload with no network reachability
  completes normally, showing the namespace does not break ordinary local execution.
- Mutation coverage does not currently target the network path; the test asserts positive
  reachability failure rather than a removed control, which is stated in the mutation report as a
  gap.
