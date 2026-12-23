#!/bin/bash
# Generic Zig-based cross C compiler for musl Rust targets.
# Usage: LUCKY_ZIG_TARGET=aarch64-linux-musl this-script <cc args>
# LUCKY_ZIG may point at a custom zig binary.
#
# Zig's `cc` driver accepts GCC-style flags only partially: for example
# `-march=armv7-a`, `-mfpu=neon`, `-mfloat-abi=hard`, `-march=rv64gc` and
# `-mabi=lp64d` (emitted by cc-rs / ring's build script) are rejected unless
# they happen to name a Zig CPU model. The Zig target itself already selects
# the right architecture/ABI (armv7 hard-float, rv64gc lp64d, ...), so drop
# those GCC-only architecture flags and let the Zig target define them.
ZIG="${LUCKY_ZIG:-/workspace/luajit-arena/bin/zig}"
TARGET="${LUCKY_ZIG_TARGET:-x86_64-linux-musl}"
args=()
skip_next=0
for a in "$@"; do
  if [ "$skip_next" = "1" ]; then skip_next=0; continue; fi
  case "$a" in
    --target=*|--target) continue ;;
    -target) skip_next=1; continue ;;
    -march=*|-mabi=*|-mfpu=*|-mfloat-abi=*|-mtune=*|-mcpu=*) continue ;;
    -mthumb|-marm) continue ;;
    -static-pie) continue ;;
    -pipe) continue ;;
  esac
  args+=("$a")
done
extra=()
case "$TARGET" in
  arm-*)
    # Match the armv7-unknown-linux-musleabihf Rust target (ARMv7-A, NEON/VFP).
    extra+=(-mcpu="${LUCKY_ZIG_ARM_CPU:-cortex_a7}")
    ;;
esac
# Optional optimization override for ring's C sources (used by the riscv64
# workaround: ring's Rust glue is built at opt-level 0, but its C crypto stays -O3).
if [ -n "${LUCKY_ZIG_RING_OPT:-}" ]; then
  case " $* " in
    *"/build/ring/"*) extra+=("-O${LUCKY_ZIG_RING_OPT}") ;;
  esac
fi
exec "$ZIG" cc -target "$TARGET" "${extra[@]}" "${args[@]}"
