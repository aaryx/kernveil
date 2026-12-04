#!/bin/sh
set -eu

REPO="aaryx/kernveil"
VERSION="${KERNVEIL_VERSION:-v0.7.0-rc.1}"
BIN_DIR="${KERNVEIL_BIN_DIR:-${HOME}/.local/bin}"
LOCAL_DIR=""
BASE_URL=""
REQUIRE_SIGNATURE=0
UNINSTALL=0

usage() {
  cat <<'EOF'
KERNVEIL Installer (Linux / macOS, User-Local, Fail-Closed)

Usage:
  install.sh [--version <vX.Y.Z>] [--bin-dir <path>] [--local-dir <dir>] [--base-url <https://...>] [--require-signature] [--uninstall]

Options:
  --version <ver>       Release tag to install (default: v0.7.0-rc.1)
  --bin-dir <dir>       Destination directory (default: ~/.local/bin)
  --local-dir <dir>     Install from a local verified release asset directory (no network)
  --base-url <url>      HTTPS release asset base URL (default: GitHub Releases for aaryx/kernveil)
  --require-signature   Fail closed unless SHA256SUMS signature (cosign) or GH provenance passes
  --uninstall           Remove kernveil binary from --bin-dir (preserves ~/.kernveil user state)
  -h, --help            Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --bin-dir)
      BIN_DIR="${2:-}"
      shift 2
      ;;
    --local-dir)
      LOCAL_DIR="${2:-}"
      shift 2
      ;;
    --base-url)
      BASE_URL="${2:-}"
      shift 2
      ;;
    --require-signature)
      REQUIRE_SIGNATURE=1
      shift 1
      ;;
    --uninstall)
      UNINSTALL=1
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

case "$VERSION" in
  ""|*..*|*/*|*\\*)
    echo "error: invalid version string: '$VERSION'" >&2
    exit 2
    ;;
esac

if [ "$UNINSTALL" -eq 1 ]; then
  TARGET="$BIN_DIR/kernveil"
  if [ -f "$TARGET" ] || [ -L "$TARGET" ]; then
    rm -f "$TARGET"
    echo "Removed $TARGET (preserved user state under ${HOME}/.kernveil)"
  else
    echo "No kernveil binary found at $TARGET"
  fi
  exit 0
fi

UNAME_S="$(uname -s | tr '[:upper:]' '[:lower:]')"
UNAME_M="$(uname -m | tr '[:upper:]' '[:lower:]')"
case "$UNAME_S" in
  linux) OS="linux" ;;
  darwin) OS="darwin" ;;
  *)
    echo "error: unsupported OS '$UNAME_S' for POSIX installer (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac
case "$UNAME_M" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture '$UNAME_M'" >&2
    exit 1
    ;;
esac

STEM="kernveil_${VERSION}_${OS}_${ARCH}"
ARCHIVE="${STEM}.tar.gz"
BIN_INSIDE="${STEM}/kernveil"

if [ -z "$BASE_URL" ]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kernveil-install.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

sha256_file() {
  f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found; refusing unverified install" >&2
    exit 1
  fi
}

fetch_file() {
  name="$1"
  dest="$2"
  if [ -n "$LOCAL_DIR" ]; then
    if [ ! -f "$LOCAL_DIR/$name" ]; then
      return 1
    fi
    cp "$LOCAL_DIR/$name" "$dest"
    return 0
  fi
  case "$BASE_URL" in
    https://*) ;;
    *)
      echo "error: refusing non-HTTPS release URL '$BASE_URL'" >&2
      exit 1
      ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$dest" "${BASE_URL}/${name}"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "${BASE_URL}/${name}"
  else
    echo "error: neither curl nor wget available" >&2
    exit 1
  fi
}

fetch_file "SHA256SUMS" "$WORK_DIR/SHA256SUMS" || {
  echo "error: failed to retrieve SHA256SUMS" >&2
  exit 1
}
fetch_file "$ARCHIVE" "$WORK_DIR/$ARCHIVE" || {
  echo "error: failed to retrieve release archive $ARCHIVE" >&2
  exit 1
}

SIG_VERIFIED=0
if fetch_file "SHA256SUMS.sigstore.json" "$WORK_DIR/SHA256SUMS.sigstore.json" 2>/dev/null; then
  if command -v cosign >/dev/null 2>&1; then
    cosign verify-blob \
      --bundle "$WORK_DIR/SHA256SUMS.sigstore.json" \
      --certificate-identity-regexp "^https://github\.com/${REPO}/\.github/workflows/release\.yml@refs/tags/" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      "$WORK_DIR/SHA256SUMS" >/dev/null
    SIG_VERIFIED=1
    echo "Verified SHA256SUMS Sigstore Cosign bundle"
  fi
fi

if [ "$SIG_VERIFIED" -eq 0 ] && command -v gh >/dev/null 2>&1 && [ -z "$LOCAL_DIR" ]; then
  if gh attestation verify "$WORK_DIR/$ARCHIVE" --repo "$REPO" >/dev/null 2>&1; then
    SIG_VERIFIED=1
    echo "Verified GitHub SLSA Build Provenance attestation"
  fi
fi

if [ "$REQUIRE_SIGNATURE" -eq 1 ] && [ "$SIG_VERIFIED" -ne 1 ]; then
  echo "error: --require-signature specified but cryptographic signature/attestation verification could not be completed" >&2
  exit 1
fi

EXPECTED_SHA="$(awk -v target="$ARCHIVE" 'NF == 2 && $2 == target && $1 ~ /^[a-f0-9]+$/ && length($1) == 64 { print $1 }' "$WORK_DIR/SHA256SUMS")"
if [ -z "$EXPECTED_SHA" ] || [ "$(printf '%s\n' "$EXPECTED_SHA" | wc -l | tr -d ' ')" -ne 1 ]; then
  echo "error: missing or invalid checksum entry for $ARCHIVE in SHA256SUMS" >&2
  exit 1
fi
ACTUAL_SHA="$(sha256_file "$WORK_DIR/$ARCHIVE")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "error: SHA256 mismatch for $ARCHIVE (got $ACTUAL_SHA, want $EXPECTED_SHA)" >&2
  exit 1
fi
echo "Verified SHA256 ($ARCHIVE): $ACTUAL_SHA"

# Inspect tar entries before extraction to fail closed on traversal or absolute paths.
tar -tzf "$WORK_DIR/$ARCHIVE" | while IFS= read -r entry; do
  case "$entry" in
    /*|*..*|*\\*)
      echo "error: unsafe path in archive: $entry" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$WORK_DIR/extract"
tar -xzf "$WORK_DIR/$ARCHIVE" -C "$WORK_DIR/extract" "$BIN_INSIDE"
STAGED_BIN="$WORK_DIR/extract/$BIN_INSIDE"
if [ ! -f "$STAGED_BIN" ] || [ -L "$STAGED_BIN" ]; then
  echo "error: extracted payload $BIN_INSIDE is missing or a symlink" >&2
  exit 1
fi
chmod 0755 "$STAGED_BIN"
"$STAGED_BIN" version --json >/dev/null

mkdir -p "$BIN_DIR"
TMP_DEST="$BIN_DIR/.kernveil.tmp.$$"
cp "$STAGED_BIN" "$TMP_DEST"
chmod 0755 "$TMP_DEST"
mv -f "$TMP_DEST" "$BIN_DIR/kernveil"

echo "Installed kernveil $VERSION to $BIN_DIR/kernveil"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: add '$BIN_DIR' to your PATH to invoke 'kernveil' directly." ;;
esac
