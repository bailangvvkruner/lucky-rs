#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
GO_BIN="${GO_BIN:-/workspace/.tools/go1.27.4/bin/go}"
mkdir -p "$ROOT/bin"
cd "$ROOT"
"$GO_BIN" build -trimpath -o "$ROOT/bin/lucky-restored" .
