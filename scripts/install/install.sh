#!/bin/sh
set -eu

REPO="aaryx/kernveil"
VERSION="${KERNVEIL_VERSION:-v0.8.0-rc.3}"
BIN_DIR="${KERNVEIL_BIN_DIR:-${HOME}/.local/bin}"
LOCAL_DIR=""
BASE_URL=""
TRUSTED_ROOT=""
ATTESTATION_BUNDLE=""
UNSAFE_LOCAL_DEV_UNAUTHENTICATED=0
UNINSTALL=0

usage() {
  cat <<'EOF'
KERNVEIL Installer (Linux / macOS, Secure-by-Default, Fail-Closed)

Official installs require verified publisher authenticity BEFORE extraction using either:
  - sigstore cosign (`cosign verify-blob` on SHA256SUMS.sigstore.json), OR
  - GitHub CLI (`gh attestation verify` enforcing workflow & exact release tag).

Usage:
  install.sh [--version <vX.Y.Z>] [--bin-dir <path>] [--local-dir <dir>] [--base-url <https://...>]
             [--trusted-root <path>] [--attestation-bundle <path>] [--uninstall]

Options:
  --version <ver>                      Release tag to install (default: v0.8.0-rc.3)
  --bin-dir <dir>                      Destination directory (default: ~/.local/bin)
  --local-dir <dir>                    Install from a local verified release asset directory (no network)
  --base-url <url>                     HTTPS release asset base URL (default: GitHub Releases for aaryx/kernveil)
  --trusted-root <path>                Optional Sigstore trusted_root.json passed to cosign verify-blob
  --attestation-bundle <path>          Optional offline GitHub attestation .jsonl passed to gh attestation verify
  --insecure-local-dev-unauthenticated Local-dev-only escape hatch (requires --local-dir; refuses remote URLs)
  --uninstall                          Remove kernveil binary from --bin-dir (preserves ~/.kernveil user state)
  -h, --help                           Show this help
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
    --trusted-root)
      TRUSTED_ROOT="${2:-}"
      shift 2
      ;;
    --attestation-bundle)
      ATTESTATION_BUNDLE="${2:-}"
      shift 2
      ;;
    --insecure-local-dev-unauthenticated)
      UNSAFE_LOCAL_DEV_UNAUTHENTICATED=1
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

if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$'; then
  echo "error: invalid version string: '$VERSION'" >&2
  exit 2
fi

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

if [ "$UNSAFE_LOCAL_DEV_UNAUTHENTICATED" -eq 1 ] && [ -z "$LOCAL_DIR" ]; then
  echo "error: --insecure-local-dev-unauthenticated is strictly restricted to --local-dir rehearsal; remote HTTPS downloads always require cryptographic publisher verification" >&2
  exit 2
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
    wget --https-only --secure-protocol=TLSv1_2 -qO "$dest" "${BASE_URL}/${name}"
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

# Step 1 (Mandatory by Default): Authenticate publisher BEFORE trusting SHA256SUMS or archive.
SIG_VERIFIED=0
ESCAPED_VERSION="$(printf '%s' "$VERSION" | sed 's/\./\\./g')"
CERT_ID_REGEX="^https://github\.com/${REPO}/\.github/workflows/release\.yml@refs/tags/${ESCAPED_VERSION}$"

if fetch_file "SHA256SUMS.sigstore.json" "$WORK_DIR/SHA256SUMS.sigstore.json" 2>/dev/null; then
  if command -v cosign >/dev/null 2>&1; then
    if [ -n "$TRUSTED_ROOT" ]; then
      if cosign verify-blob \
        --bundle "$WORK_DIR/SHA256SUMS.sigstore.json" \
        --trusted-root "$TRUSTED_ROOT" \
        --offline=true \
        --certificate-identity-regexp "$CERT_ID_REGEX" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "$WORK_DIR/SHA256SUMS" >/dev/null 2>&1; then
        SIG_VERIFIED=1
        echo "Authenticated publisher via Cosign + explicit trusted root (SHA256SUMS)"
      else
        echo "error: cosign verify-blob with --trusted-root rejected SHA256SUMS publisher identity or signature" >&2
        exit 1
      fi
    elif cosign verify-blob \
      --bundle "$WORK_DIR/SHA256SUMS.sigstore.json" \
      --certificate-identity-regexp "$CERT_ID_REGEX" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      "$WORK_DIR/SHA256SUMS" >/dev/null 2>&1; then
      SIG_VERIFIED=1
      echo "Authenticated publisher via Cosign OIDC bundle (SHA256SUMS)"
    else
      echo "error: cosign verify-blob rejected SHA256SUMS publisher identity or signature" >&2
      exit 1
    fi
  fi
fi

if [ "$SIG_VERIFIED" -eq 0 ] && command -v gh >/dev/null 2>&1; then
  if [ -n "$ATTESTATION_BUNDLE" ]; then
    if gh attestation verify "$WORK_DIR/$ARCHIVE" \
      --repo "$REPO" \
      --bundle "$ATTESTATION_BUNDLE" \
      --signer-workflow "${REPO}/.github/workflows/release.yml" \
      --source-ref "refs/tags/${VERSION}" \
      --deny-self-hosted-runners >/dev/null 2>&1; then
      SIG_VERIFIED=1
      echo "Authenticated publisher via offline GitHub SLSA Build Provenance bundle ($ARCHIVE)"
    else
      echo "error: gh attestation verify (--bundle) failed for $ARCHIVE" >&2
      exit 1
    fi
  elif [ -z "$LOCAL_DIR" ]; then
    if gh attestation verify "$WORK_DIR/$ARCHIVE" \
      --repo "$REPO" \
      --signer-workflow "${REPO}/.github/workflows/release.yml" \
      --source-ref "refs/tags/${VERSION}" \
      --deny-self-hosted-runners >/dev/null 2>&1; then
      SIG_VERIFIED=1
      echo "Authenticated publisher via GitHub SLSA Build Provenance ($ARCHIVE)"
    else
      echo "error: gh attestation verify failed for $ARCHIVE" >&2
      exit 1
    fi
  fi
fi

if [ "$SIG_VERIFIED" -ne 1 ]; then
  if [ "$UNSAFE_LOCAL_DEV_UNAUTHENTICATED" -eq 1 ] && [ -n "$LOCAL_DIR" ]; then
    echo "WARNING: UNAUTHENTICATED LOCAL-DEV CHECKSUM-ONLY MODE (--insecure-local-dev-unauthenticated); no publisher authenticity verified!" >&2
  else
    echo "error: refusing unauthenticated install for $ARCHIVE ($VERSION)." >&2
    echo "Install a trusted verifier (cosign or gh CLI >= 2.49) and supply valid signature/attestation material," >&2
    echo "or verify manually per docs/security/trusted-verifier-bootstrap.md and docs/user-guides/verify-release.md." >&2
    exit 1
  fi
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

# Inspect tar entries and entry types before extraction to fail closed on traversal, absolute paths, symlinks, hardlinks, or special devices.
TAR_LIST="$WORK_DIR/tar_entries.txt"
tar -tvzf "$WORK_DIR/$ARCHIVE" > "$TAR_LIST"
while IFS= read -r line; do
  [ -n "$line" ] || continue
  ftype="$(printf '%s' "$line" | cut -c1)"
  case "$ftype" in
    -|d) ;;
    *)
      echo "error: unsafe non-regular/symlink archive member in $ARCHIVE: $line" >&2
      exit 1
      ;;
  esac
done < "$TAR_LIST"

TAR_NAMES="$WORK_DIR/tar_names.txt"
tar -tzf "$WORK_DIR/$ARCHIVE" > "$TAR_NAMES"
while IFS= read -r entry; do
  case "$entry" in
    /*|*..*|*\\*)
      echo "error: unsafe path in archive: $entry" >&2
      exit 1
      ;;
  esac
done < "$TAR_NAMES"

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
