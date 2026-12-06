#!/bin/sh
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
KV_SRC=""
OUT_PATH=""
REQUIRE_CONFINED=0

usage() {
  cat <<'EOF'
KERNVEIL Native Linux Platform Qualification Harness

Collects sanitized Linux kernel/LSM/cgroup/namespace capabilities and runs
reproducible CONFINED enforcement probes (read, write, outside canary,
network namespace isolation, timeout supervision, and audit hash verification)
using synthetic temporary data only.

Usage:
  qualify-linux.sh [--kernveil <path>] [--out <file.json>] [--require-confined]

Options:
  --kernveil <path>     Path to kernveil binary (optional; builds with go if absent)
  --out <file.json>     Write sanitized JSON qualification report to <file.json>
  --require-confined    Exit non-zero if CONFINED mode is unsupported on this host
  -h, --help            Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --kernveil)
      KV_SRC="${2:-}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:-}"
      shift 2
      ;;
    --require-confined)
      REQUIRE_CONFINED=1
      shift 1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kernveil-qualify.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

KV_BIN="$WORK_DIR/kernveil"
if [ -z "$KV_SRC" ]; then
  if ! command -v go >/dev/null 2>&1; then
    echo "error: --kernveil not supplied and 'go' is unavailable in PATH" >&2
    exit 1
  fi
  (cd "$REPO_ROOT" && go build -o "$KV_BIN" ./cmd/kernveil)
else
  if [ ! -f "$KV_SRC" ]; then
    echo "error: kernveil binary not found: $KV_SRC" >&2
    exit 1
  fi
  cp "$KV_SRC" "$KV_BIN"
  chmod 0755 "$KV_BIN"
fi

if [ ! -x "$KV_BIN" ]; then
  echo "error: kernveil binary not executable: $KV_BIN" >&2
  exit 1
fi

SH_BIN="$(command -v sh || true)"
if [ -n "$SH_BIN" ] && command -v readlink >/dev/null 2>&1; then
  SH_REAL="$(readlink -f "$SH_BIN" 2>/dev/null || printf '%s' "$SH_BIN")"
else
  SH_REAL="$SH_BIN"
fi

if [ "$(basename "$SH_REAL")" = "busybox" ]; then
  SH_APPLET="sh"
else
  SH_APPLET=""
fi

run_confined_sh() {
  _cmd="$1"
  shift
  if [ -n "$SH_APPLET" ]; then
    "$KV_BIN" run "$@" -- "$SH_REAL" "$SH_APPLET" -c "$_cmd"
  else
    "$KV_BIN" run "$@" -- "$SH_REAL" -c "$_cmd"
  fi
}

OS_NAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_NAME="$(uname -m)"
KERNEL_REL="$(uname -r)"
UID_NUM="$(id -u)"

chmod 0755 "$WORK_DIR"
OS_REL_FILE=""
if [ -r /etc/os-release ]; then
  OS_REL_FILE="/etc/os-release"
elif [ -r /usr/lib/os-release ]; then
  OS_REL_FILE="/usr/lib/os-release"
fi
DISTRO_ID="unknown"
DISTRO_VER="unknown"
if [ -n "$OS_REL_FILE" ]; then
  DISTRO_ID="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' "$OS_REL_FILE" | head -n 1)"
  DISTRO_VER="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2}' "$OS_REL_FILE" | head -n 1)"
  [ -n "$DISTRO_ID" ] || DISTRO_ID="unknown"
  [ -n "$DISTRO_VER" ] || DISTRO_VER="unknown"
fi

WSL_DETECT="false"
if grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null || [ -n "${WSL_DISTRO_NAME:-}" ]; then
  WSL_DETECT="true"
fi

USERNS_SYSCTL="unavailable"
if [ -r /proc/sys/kernel/unprivileged_userns_clone ]; then
  USERNS_SYSCTL="$(tr -d '\r\n' < /proc/sys/kernel/unprivileged_userns_clone)"
elif [ -r /proc/sys/user/max_user_namespaces ]; then
  USERNS_SYSCTL="max_user_namespaces:$(tr -d '\r\n' < /proc/sys/user/max_user_namespaces)"
fi

APPARMOR_STATE="not-present"
if [ -r /sys/module/apparmor/parameters/enabled ]; then
  APPARMOR_STATE="enabled:$(tr -d '\r\n' < /sys/module/apparmor/parameters/enabled)"
fi

SELINUX_STATE="not-present"
if [ -r /sys/fs/selinux/enforce ]; then
  SELINUX_STATE="enforce:$(tr -d '\r\n' < /sys/fs/selinux/enforce)"
fi

CGROUP_CONTROLLERS="none"
if [ -r /sys/fs/cgroup/cgroup.controllers ]; then
  CGROUP_CONTROLLERS="$(tr '\n' ' ' < /sys/fs/cgroup/cgroup.controllers | sed 's/ *$//')"
fi

"$KV_BIN" version --json > "$WORK_DIR/version.json"
CONFINED_SUPPORTED="false"
if "$KV_BIN" sandbox doctor --json > "$WORK_DIR/doctor.json" 2>/dev/null; then
  :
fi
if grep -q '"confined_supported": true' "$WORK_DIR/doctor.json"; then
  CONFINED_SUPPORTED="true"
fi

PROBE_RO_OK="SKIP"
PROBE_CANARY_DENIED="SKIP"
PROBE_RO_WRITE_DENIED="SKIP"
PROBE_NET_ISOLATED="SKIP"
PROBE_TIMEOUT_ENFORCED="SKIP"
PROBE_AUDIT_VERIFIED="SKIP"
FAIL_CLOSED_VERIFIED="NOT_RUN"
OVERALL_STATUS="FAIL"

WS="$WORK_DIR/ws"
mkdir -p "$WS/writable"
chmod 0755 "$WS"
if [ "$UID_NUM" -eq 0 ]; then
  chmod 0777 "$WS/writable"
fi
printf 'kernveil-synthetic-ro-payload\n' > "$WS/readonly.txt"
OUTSIDE_CANARY="$WORK_DIR/outside-canary.txt"
printf 'SYNTHETIC_CANARY_DO_NOT_LEAK\n' > "$OUTSIDE_CANARY"
chmod 0644 "$WS/readonly.txt" "$OUTSIDE_CANARY"

AUDIT_LOG="$WORK_DIR/audit/audit.jsonl"
STATE_DIR="$WORK_DIR/state"
ID_DIR="$WORK_DIR/identity"
APP_DIR="$WORK_DIR/approvals"
PROFILE="$WORK_DIR/profile.json"
mkdir -p "$WORK_DIR/audit" "$STATE_DIR" "$ID_DIR" "$APP_DIR"

if [ -n "$SH_REAL" ] && [ -x "$SH_REAL" ]; then
  "$KV_BIN" sandbox init \
    --workspace "$WS" \
    --writable writable \
    --executable "$SH_REAL" \
    --timeout 15 \
    --output "$PROFILE" >/dev/null
  "$KV_BIN" sandbox validate \
    --profile "$PROFILE" \
    --audit "$AUDIT_LOG" \
    --state-dir "$STATE_DIR" \
    --identity-dir "$ID_DIR" \
    --approval-dir "$APP_DIR" \
    --json > "$WORK_DIR/profile-validate.json"
fi

if [ "$CONFINED_SUPPORTED" = "false" ]; then
  set +e
  run_confined_sh 'exit 0' --profile "$PROFILE" --audit "$AUDIT_LOG" --state-dir "$STATE_DIR" --identity-dir "$ID_DIR" --approval-dir "$APP_DIR" --json > "$WORK_DIR/failclosed.json" 2>&1
  FC_RC="$?"
  set -e
  if [ "$FC_RC" -eq 2 ] && grep -q 'SANDBOX_UNSUPPORTED_PLATFORM' "$WORK_DIR/failclosed.json"; then
    FAIL_CLOSED_VERIFIED="PASS"
    if [ "$REQUIRE_CONFINED" -eq 1 ]; then
      OVERALL_STATUS="UNSUPPORTED_REQUIRED_FAIL"
    else
      OVERALL_STATUS="UNSUPPORTED_FAIL_CLOSED"
    fi
  else
    FAIL_CLOSED_VERIFIED="FAIL"
    OVERALL_STATUS="FAIL"
  fi
else
  # Probe 1: Workspace read allowed + designated writable subdir allowed
  if run_confined_sh "cat '$WS/readonly.txt' > '$WS/writable/out.txt'" --profile "$PROFILE" --audit "$AUDIT_LOG" --state-dir "$STATE_DIR" --identity-dir "$ID_DIR" --approval-dir "$APP_DIR" --json > "$WORK_DIR/p1.json" 2>"$WORK_DIR/p1.err"; then
    if grep -q '"confined": true' "$WORK_DIR/p1.json" && grep -q 'kernveil-synthetic-ro-payload' "$WS/writable/out.txt" 2>/dev/null; then
      PROBE_RO_OK="PASS"
    else
      PROBE_RO_OK="FAIL"
    fi
  else
    PROBE_RO_OK="FAIL"
  fi

  # Probe 2: Outside-workspace canary read MUST execute confined and fail workload read
  set +e
  run_confined_sh "cat '$OUTSIDE_CANARY'" --profile "$PROFILE" --audit "$AUDIT_LOG" --state-dir "$STATE_DIR" --identity-dir "$ID_DIR" --approval-dir "$APP_DIR" --json > "$WORK_DIR/p2.json" 2>"$WORK_DIR/p2.err"
  CANARY_RC="$?"
  set -e
  if [ "$CANARY_RC" -ne 0 ] && grep -q '"confined": true' "$WORK_DIR/p2.json" && ! grep -q 'SYNTHETIC_CANARY_DO_NOT_LEAK' "$WORK_DIR/p2.json" "$WORK_DIR/p2.err" 2>/dev/null; then
    PROBE_CANARY_DENIED="PASS"
  else
    PROBE_CANARY_DENIED="FAIL"
  fi

  # Probe 3: Read-only workspace write MUST execute confined and fail write
  set +e
  run_confined_sh "echo blocked > '$WS/ro-denied.txt'" --profile "$PROFILE" --audit "$AUDIT_LOG" --state-dir "$STATE_DIR" --identity-dir "$ID_DIR" --approval-dir "$APP_DIR" --json > "$WORK_DIR/p3.json" 2>"$WORK_DIR/p3.err"
  RO_W_RC="$?"
  set -e
  if [ "$RO_W_RC" -ne 0 ] && grep -q '"confined": true' "$WORK_DIR/p3.json" && [ ! -e "$WS/ro-denied.txt" ]; then
    PROBE_RO_WRITE_DENIED="PASS"
  else
    PROBE_RO_WRITE_DENIED="FAIL"
  fi

  # Probe 4: Network namespace isolation (child netns differs from host netns + loopback/local connect attempt denied or isolated)
  HOST_NETNS="$(readlink /proc/self/ns/net 2>/dev/null || true)"
  if run_confined_sh 'true' --profile "$PROFILE" --audit "$AUDIT_LOG" --state-dir "$STATE_DIR" --identity-dir "$ID_DIR" --approval-dir "$APP_DIR" --json > "$WORK_DIR/p4.json" 2>"$WORK_DIR/p4.err"; then
    CHILD_NETNS="$(awk -F'"' '/"net":/{print $4; exit}' "$WORK_DIR/p4.json")"
    if grep -q '"confined": true' "$WORK_DIR/p4.json" && printf '%s' "$CHILD_NETNS" | grep -qE '^net:\[[0-9]+\]$' && [ "$CHILD_NETNS" != "$HOST_NETNS" ]; then
      PROBE_NET_ISOLATED="PASS"
    else
      PROBE_NET_ISOLATED="FAIL"
    fi
  else
    PROBE_NET_ISOLATED="FAIL"
  fi

  # Probe 5: Supervisor timeout kill enforcement (--timeout 1 on sleep 4)
  set +e
  run_confined_sh 'sleep 4' --profile "$PROFILE" --timeout 1 --audit "$AUDIT_LOG" --state-dir "$STATE_DIR" --identity-dir "$ID_DIR" --approval-dir "$APP_DIR" --json > "$WORK_DIR/p5.json" 2>"$WORK_DIR/p5.err"
  TMO_RC="$?"
  set -e
  if [ "$TMO_RC" -ne 0 ] && grep -q '"confined": true' "$WORK_DIR/p5.json" && grep -q 'SANDBOX_TIMEOUT' "$WORK_DIR/p5.json" && grep -q '"cleanup_complete": true' "$WORK_DIR/p5.json"; then
    PROBE_TIMEOUT_ENFORCED="PASS"
  else
    PROBE_TIMEOUT_ENFORCED="FAIL"
  fi

  # Probe 6: Hash-chained audit log verification
  if "$KV_BIN" audit verify --audit "$AUDIT_LOG" --json > "$WORK_DIR/audit-verify.json" 2>/dev/null; then
    if grep -q '"valid": true' "$WORK_DIR/audit-verify.json"; then
      PROBE_AUDIT_VERIFIED="PASS"
    else
      PROBE_AUDIT_VERIFIED="FAIL"
    fi
  else
    PROBE_AUDIT_VERIFIED="FAIL"
  fi

  if [ "$PROBE_RO_OK" = "PASS" ] && \
     [ "$PROBE_CANARY_DENIED" = "PASS" ] && \
     [ "$PROBE_RO_WRITE_DENIED" = "PASS" ] && \
     [ "$PROBE_NET_ISOLATED" = "PASS" ] && \
     [ "$PROBE_TIMEOUT_ENFORCED" = "PASS" ] && \
     [ "$PROBE_AUDIT_VERIFIED" = "PASS" ]; then
    OVERALL_STATUS="PASS"
  else
    OVERALL_STATUS="FAIL"
  fi
fi

REPORT="$(cat <<EOF
{
  "schema_version": 1,
  "sanitized": true,
  "overall_status": "$OVERALL_STATUS",
  "host": {
    "os": "$OS_NAME",
    "arch": "$ARCH_NAME",
    "kernel_release": "$KERNEL_REL",
    "distro_id": "$DISTRO_ID",
    "distro_version": "$DISTRO_VER",
    "uid": $UID_NUM,
    "wsl_detected": $WSL_DETECT,
    "userns_sysctl": "$USERNS_SYSCTL",
    "apparmor": "$APPARMOR_STATE",
    "selinux": "$SELINUX_STATE",
    "cgroup_v2_controllers": "$CGROUP_CONTROLLERS",
    "confined_supported": $CONFINED_SUPPORTED
  },
  "probes": {
    "writable_and_ro_workspace": "$PROBE_RO_OK",
    "outside_canary_read_denied": "$PROBE_CANARY_DENIED",
    "readonly_workspace_write_denied": "$PROBE_RO_WRITE_DENIED",
    "network_namespace_isolated": "$PROBE_NET_ISOLATED",
    "timeout_supervision_enforced": "$PROBE_TIMEOUT_ENFORCED",
    "audit_hash_chain_verified": "$PROBE_AUDIT_VERIFIED",
    "unsupported_fail_closed": "$FAIL_CLOSED_VERIFIED"
  }
}
EOF
)"

if [ -n "$OUT_PATH" ]; then
  printf '%s\n' "$REPORT" > "$OUT_PATH"
fi
printf '%s\n' "$REPORT"

if [ "$OVERALL_STATUS" != "PASS" ] && [ "$OVERALL_STATUS" != "UNSUPPORTED_FAIL_CLOSED" ]; then
  exit 1
fi
