#!/bin/sh
# Query recovered Go pclntab functions/files/lines from the official memory dump.
# Example: ./tools/pcln.sh -file modules/ddns/api -limit 20
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO_BIN="${GO_BIN:-/workspace/.tools/go1.27.4/bin/go}"
cd "$ROOT"
exec "$GO_BIN" run ./tools/pcln -bin "${LUCKY_GO_BINARY:-/workspace/lucky-official/lucky.fixed}" "$@"
