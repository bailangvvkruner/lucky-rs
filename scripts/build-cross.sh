#!/bin/bash
# Cross-compile fully static musl lucky-rs binaries for OpenWrt, Raspberry Pi
# and other ARM / RISC-V Linux boards.
#
# Usage:
#   scripts/build-cross.sh                 # all supported targets
#   scripts/build-cross.sh aarch64 armv7   # selected targets
#
# Supported target names:
#   x86_64    x86_64-unknown-linux-musl        (* OpenWrt x86 / generic PC)
#   aarch64   aarch64-unknown-linux-musl       (Raspberry Pi 3/4/5 64-bit, arm64 OpenWrt)
#   armv7     armv7-unknown-linux-musleabihf   (Raspberry Pi 2/3/4 32-bit, armv7 OpenWrt)
#   riscv64   riscv64gc-unknown-linux-musl     (RISC-V 64 boards)
#
# Requirements:
#   rustup target add aarch64-unknown-linux-musl \
#                     armv7-unknown-linux-musleabihf \
#                     riscv64gc-unknown-linux-musl
#   Zig (found via $ZIG, `command -v zig`, or /workspace/luajit-arena/bin/zig)
#
# Environment:
#   ZIG          path to the Zig binary used as the cross C compiler
#   DIST_DIR     output directory (default: <repo>/dist)
#   NO_DIST=1    keep artifacts in target/<triple>/release/ only
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/build-env.sh

if [ -n "${ZIG:-}" ]; then
  :
elif command -v zig >/dev/null 2>&1; then
  ZIG="$(command -v zig)"
elif [ -x /workspace/luajit-arena/bin/zig ]; then
  ZIG=/workspace/luajit-arena/bin/zig
else
  echo "zig not found; install Zig or pass ZIG=/path/to/zig" >&2
  exit 1
fi
export LUCKY_ZIG="$ZIG"

TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  TARGETS=(x86_64 aarch64 armv7 riscv64)
fi

DIST_DIR="${DIST_DIR:-$PWD/dist}"

build_target() {
  local name="$1"
  local triple zig_target norm label
  local cc ar linker rustflags="" ring_opt="" ring_c_opt=""
  local profile_overrides=()
  local cargo_args=()
  case "$name" in
    x86_64)
      triple=x86_64-unknown-linux-musl
      label=x86_64-musl
      cc="$PWD/scripts/zig-musl-cc.sh"
      ar="$PWD/scripts/zig-musl-ar.sh"
      linker="$PWD/scripts/rust-lld-musl.sh"
      ;;
    aarch64)
      triple=aarch64-unknown-linux-musl
      zig_target=aarch64-linux-musl
      label=aarch64-musl
      # Thin LTO keeps peak RSS inside an 8 GiB build host without swap.
      profile_overrides=("CARGO_PROFILE_RELEASE_LTO=thin" "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16")
      cc="$PWD/scripts/zig-cross-cc.sh"
      ar="$PWD/scripts/zig-musl-ar.sh"
      linker="$PWD/scripts/rust-lld-cross.sh"
      ;;
    armv7)
      triple=armv7-unknown-linux-musleabihf
      zig_target=arm-linux-musleabihf
      label=armv7-musleabihf
      # Thin LTO avoids fat-LTO peaks above available RAM on small build hosts.
      profile_overrides=("CARGO_PROFILE_RELEASE_LTO=thin" "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16")
      cc="$PWD/scripts/zig-cross-cc.sh"
      ar="$PWD/scripts/zig-musl-ar.sh"
      linker="$PWD/scripts/rust-lld-cross.sh"
      ;;
    riscv64)
      triple=riscv64gc-unknown-linux-musl
      zig_target=riscv64-linux-musl
      label=riscv64-musl
      # The riscv64gc musl Rust target is not crt-static by default.
      rustflags="-C target-feature=+crt-static"
      # Workaround for a rustc/LLVM riscv64 miscompilation in ring's Rust glue
      # at opt-level >= 1 (TLS records fail with bad MAC): build the ring crate
      # at opt-level 0, keep ring's C crypto at -O3, and skip LTO. Verified by
      # the restored-go core/g25 E2E suites (incl. HTTPS admin listener).
      ring_opt="0"
      ring_c_opt="3"
      profile_overrides=("CARGO_PROFILE_RELEASE_LTO=false" "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16")
      cc="$PWD/scripts/zig-cross-cc.sh"
      ar="$PWD/scripts/zig-musl-ar.sh"
      linker="$PWD/scripts/rust-lld-cross.sh"
      ;;
    *)
      echo "unknown target '$name' (expected: x86_64 aarch64 armv7 riscv64)" >&2
      return 2
      ;;
  esac

  local norm_env
  norm_env="$(echo "$triple" | tr 'a-z-' 'A-Z_')"
  local lower_env
  lower_env="$(echo "$triple" | tr '-' '_')"
  if ! rustc --print target-libdir --target "$triple" >/dev/null 2>&1 || \
     [ ! -d "$(rustc --print target-libdir --target "$triple" 2>/dev/null)" ]; then
    echo "rust target std for $triple is not installed; run: rustup target add $triple" >&2
    return 1
  fi
  local envargs=()
  if [ "$name" != "x86_64" ]; then
    envargs+=("LUCKY_ZIG_TARGET=$zig_target")
  fi
  if [ -n "$rustflags" ]; then
    envargs+=("CARGO_TARGET_${norm_env}_RUSTFLAGS=$rustflags")
  fi
  if [ -n "$ring_c_opt" ]; then
    envargs+=("LUCKY_ZIG_RING_OPT=$ring_c_opt")
  fi
  if [ -n "$ring_opt" ]; then
    cargo_args+=(--config "profile.release.package.ring.opt-level=$ring_opt")
  fi
  if [ ${#profile_overrides[@]} -gt 0 ]; then
    envargs+=("${profile_overrides[@]}")
  fi
  local start
  start=$(date +%s)
  env "${envargs[@]}" \
    "CC_${lower_env}=$cc" \
    "AR_${lower_env}=$ar" \
    "CARGO_TARGET_${norm_env}_LINKER=$linker" \
    cargo build --release --target "$triple" "${cargo_args[@]}"
  local bin="target/$triple/release/lucky-rs"
  local dur=$(( $(date +%s) - start ))
  echo "built $name ($triple) in ${dur}s: $bin ($(stat -c%s "$bin") bytes)"
  if [ "${NO_DIST:-0}" != "1" ]; then
    mkdir -p "$DIST_DIR"
    install -m 755 "$bin" "$DIST_DIR/lucky-rs-linux-$label"
    ( cd "$DIST_DIR" && sha256sum "lucky-rs-linux-$label" )
  fi
}

for t in "${TARGETS[@]}"; do
  build_target "$t"
done
