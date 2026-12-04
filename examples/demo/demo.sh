#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="$(mktemp -d)"
trap 'rm -rf "$DEMO_DIR"' EXIT

mkdir -p "$DEMO_DIR/bin"
KV="$DEMO_DIR/bin/kernveil"
MOCK="$DEMO_DIR/bin/mockmcp"

cd "$REPO_ROOT"
echo "=== KERNVEIL Offline Demo ($DEMO_DIR) ==="
go build -o "$KV" ./cmd/kernveil
go build -o "$MOCK" ./testdata/mockmcp

echo "--- 1. Platform & Doctor ---"
"$KV" version --json
"$KV" doctor --json

echo "--- 2. Initialize & Validate Default-Deny Policy ---"
CFG="$DEMO_DIR/kernveil.json"
"$KV" init --output "$CFG"
"$KV" policy validate --config "$CFG" --json

echo "--- 3. MCP Tool Discovery (non-executing) ---"
"$KV" tools list --config "$CFG" --json -- "$MOCK"

echo "--- 4. Rooted Offline Sigstore Provenance Verification ---"
TR_STORE="$DEMO_DIR/trustroots"
SUMS="$REPO_ROOT/internal/provenance/testdata/v0.7.0-rc.1_SHA256SUMS"
BUNDLE="$REPO_ROOT/internal/provenance/testdata/v0.7.0-rc.1_SHA256SUMS.sigstore.json"
TR_JSON="$REPO_ROOT/internal/provenance/testdata/sigstore_public_good_trusted_root.json"
SHA="$(sha256sum "$SUMS" | awk '{print $1}')"

"$KV" provenance root init --store "$TR_STORE" --root-id public-good-v1 --file "$TR_JSON" --ttl-hours 720 --json
"$KV" provenance verify \
  --envelope "$BUNDLE" \
  --digest "sha256:${SHA}" \
  --sigstore-root "$TR_STORE" \
  --oidc-issuer https://token.actions.githubusercontent.com \
  --cert-san https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1 \
  --source-repo https://github.com/aaryx/kernveil \
  --require-github-hosted \
  --json

echo "DEMO COMPLETED SUCCESSFULLY (offline)"
