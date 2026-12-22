#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
GO_BIN="${GO_BIN:-go}"
mkdir -p "$ROOT/bin"
cd "$ROOT"
CGO_ENABLED="${CGO_ENABLED:-0}" "$GO_BIN" build -trimpath -buildvcs=false -ldflags "-s -w" -o "$ROOT/bin/lucky-restored" .
