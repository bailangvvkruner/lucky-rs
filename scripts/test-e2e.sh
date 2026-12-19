#!/bin/bash
# Run the end-to-end suite against a selected binary.
# Usage: scripts/test-e2e.sh [path/to/lucky-rs]
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${1:-${LUCKY_BIN:-target/release/lucky-rs}}"
if [ ! -x "$BIN" ]; then
  echo "binary not found or not executable: $BIN" >&2
  exit 1
fi
LUCKY_BIN="$BIN" node tests/e2e.mjs
