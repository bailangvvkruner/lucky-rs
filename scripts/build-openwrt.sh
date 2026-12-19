#!/bin/bash
# Cross-compile a fully static x86_64 Linux (musl) binary for OpenWrt / generic routers.
# Requires rustup target x86_64-unknown-linux-musl and Zig (used as C compiler/linker).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/build-env.sh
TARGET="${TARGET:-x86_64-unknown-linux-musl}"
if command -v zig >/dev/null 2>&1; then
  ZIG="$(command -v zig)"
elif [ -x /workspace/luajit-arena/bin/zig ]; then
  ZIG=/workspace/luajit-arena/bin/zig
else
  echo "zig not found; install Zig or pass ZIG=/path/to/zig" >&2; exit 1
fi
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-$PWD/scripts/zig-musl-cc.sh}"
export AR_x86_64_unknown_linux_musl="${AR_x86_64_unknown_linux_musl:-$PWD/scripts/zig-musl-ar.sh}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-$PWD/scripts/rust-lld-musl.sh}"
# Wrappers read LUCKY_ZIG so a custom Zig path works without editing them.
export LUCKY_ZIG="$ZIG"
cargo build --release --target "$TARGET" "$@"
ls -lh "target/$TARGET/release/lucky-rs"
echo "Static OpenWRT binary: target/$TARGET/release/lucky-rs"
