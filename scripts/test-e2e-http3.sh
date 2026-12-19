#!/bin/bash
# Build the HTTP/3 test client (if needed) and run the HTTP/3 e2e suite.
# Usage: scripts/test-e2e-http3.sh [path/to/lucky-rs] [path/to/h3_client]
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${1:-${LUCKY_BIN:-target/release/lucky-rs}}"
H3="${2:-${H3_CLIENT:-target/release/examples/h3_client}}"
if [ ! -x "$BIN" ]; then echo "binary not found: $BIN" >&2; exit 1; fi
if [ ! -x "$H3" ]; then
  if ! command -v cargo >/dev/null 2>&1 && [ -f scripts/build-env.sh ]; then
    # shellcheck disable=SC1091
    source scripts/build-env.sh
  fi
  if command -v cargo >/dev/null 2>&1; then
    cargo build --release --example h3_client
  else
    echo "h3 client not found: $H3" >&2; exit 1
  fi
fi
LUCKY_BIN="$BIN" H3_CLIENT="$H3" node tests/e2e-http3.mjs
