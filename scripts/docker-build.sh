#!/bin/bash
# Build lucky-rs inside Docker; no local Rust toolchain or target/ artifacts are used.
# Usage: scripts/docker-build.sh [runtime|builder|e2e]
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_HOST="${DOCKER_HOST:-unix:///var/run/docker.sock}"
TARGET="${1:-runtime}"
TAG="${LUCKY_IMAGE:-lucky-rs:$TARGET}"
docker build --target "$TARGET" -t "$TAG" .
if [ "$TARGET" = "runtime" ]; then
  mkdir -p dist
  CID="$(docker create "$TAG")"
  trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT
  docker cp "$CID:/usr/local/bin/lucky-rs" dist/lucky-rs-linux-x86_64-musl
  chmod +x dist/lucky-rs-linux-x86_64-musl
  docker rm -f "$CID" >/dev/null 2>&1 || true
  trap - EXIT
  UPX_BIN="${UPX_BIN:-upx}"
  if [ "${LUCKY_UPX:-1}" = "1" ] && command -v "$UPX_BIN" >/dev/null 2>&1; then
    cp -f dist/lucky-rs-linux-x86_64-musl dist/lucky-rs-linux-x86_64-musl.raw
    "$UPX_BIN" --best --lzma dist/lucky-rs-linux-x86_64-musl >/dev/null
    ls -lh dist/lucky-rs-linux-x86_64-musl dist/lucky-rs-linux-x86_64-musl.raw
  else
    rm -f dist/lucky-rs-linux-x86_64-musl.raw
    [ "${LUCKY_UPX:-1}" = "1" ] && echo "upx not found (set UPX_BIN or install upx); keeping uncompressed binary" >&2
    ls -lh dist/lucky-rs-linux-x86_64-musl
  fi
fi
