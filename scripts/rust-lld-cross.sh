#!/bin/bash
# Link static musl binaries with rustc's bundled rust-lld (gnu flavor) using the
# self-contained musl CRT/libc shipped with the Rust target. Generic over target.
set -e
if [ -n "${RUST_LLD:-}" ]; then
  LLD="$RUST_LLD"
else
  SYSROOT="$(rustc --print sysroot 2>/dev/null || true)"
  LLD="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
  if [ ! -x "$LLD" ]; then
    LLD="/workspace/luajit-arena/tools/rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
  fi
fi
args=()
for a in "$@"; do
  case "$a" in
    -m64|-m32|-march=*|-mtune=*|-nostartfiles|-nodefaultlibs) ;;
    -static-pie) args+=(-static -pie) ;;
    -Wl,*)
      IFS=',' read -r -a parts <<< "${a#-Wl,}"
      for p in "${parts[@]}"; do
        case "$p" in
          -O1|-O2|-O3|--eh-frame-hdr) ;;
          *) args+=("$p") ;;
        esac
      done
      ;;
    *) args+=("$a") ;;
  esac
done
exec "$LLD" -flavor gnu "${args[@]}"
