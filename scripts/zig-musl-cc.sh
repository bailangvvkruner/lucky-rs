#!/bin/bash
# Cross C compiler / linker for x86_64 musl (static) using Zig.
# cc-rs passes the Rust target triple (x86_64-unknown-linux-musl); Zig wants x86_64-linux-musl.
ZIG="${LUCKY_ZIG:-/workspace/luajit-arena/bin/zig}"
args=()
skip_next=0
is_compile=0
is_query=0
for a in "$@"; do
  case "$a" in
    -c|-E|-S|-M|-MM|-MD|-MMD) is_compile=1 ;;
    --version|-v|-print-*|--print-*) is_query=1 ;;
  esac
done
for a in "$@"; do
  if [ "$skip_next" = "1" ]; then skip_next=0; continue; fi
  case "$a" in
    --target=*|--target) continue ;;
    -target) skip_next=1; continue ;;
  esac
  args+=("$a")
done
extra=()
# Rust's musl target links its own self-contained CRT/libc. Prevent Zig from
# injecting another copy of crt1/crti/libc on final link invocations.
if [ "$is_compile" = "0" ] && [ "$is_query" = "0" ]; then
  extra+=(-nostdlib)
fi
exec "$ZIG" cc -target x86_64-linux-musl "${extra[@]}" "${args[@]}"
