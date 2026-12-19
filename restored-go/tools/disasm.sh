#!/bin/sh
# Build an objdump-able ELF from the official memory dump and disassemble
# functions matching a regex (e.g. './tools/disasm.sh "modules/ddns/api"').
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO_BIN="${GO_BIN:-/workspace/.tools/go1.27.4/bin/go}"
ELF="${LUCKY_ELF:-/tmp/lucky.elf}"
if [ ! -f "$ELF" ] || [ "${LUCKY_ELF_REBUILD:-0}" = "1" ]; then
  (cd "$ROOT" && "$GO_BIN" run ./tools/elfrepair -out "$ELF")
fi
exec "$GO_BIN" tool objdump -s "${1:-github.com/gdy666/lucky}" "$ELF"
