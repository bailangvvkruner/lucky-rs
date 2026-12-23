#!/bin/bash
# Build the vm-test Docker target and boot OpenWrt x86_64 in QEMU inside it.
# The host only needs Docker (for the daemon socket); /dev/kvm is passed
# through when usable so the guest runs under KVM, otherwise it falls back to
# TCG. QEMU, e2fsprogs and the OpenWrt image download/cache are all inside the
# container.
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_HOST="${DOCKER_HOST:-unix:///var/run/docker.sock}"
TAG="${LUCKY_VM_TEST_IMAGE:-lucky-rs-vm-test:local}"

docker build --target vm-test -t "$TAG" .

CACHE_DIR="${OPENWRT_VM_CACHE:-$PWD/.cache/openwrt-vm}"
mkdir -p "$CACHE_DIR"
RUN_ARGS=(--rm -v "$CACHE_DIR:/cache" -e OPENWRT_VM_CACHE=/cache)

if [ -e /dev/kvm ]; then
  if [ "$(id -u)" = 0 ] || { [ -r /dev/kvm ] && [ -w /dev/kvm ]; }; then
    RUN_ARGS+=(--device /dev/kvm)
  else
    echo "[vm] /dev/kvm is not readable/writable by $(id -un); falling back to TCG" >&2
    RUN_ARGS+=(-e OPENWRT_VM_ACCEL=tcg)
  fi
else
  echo "[vm] /dev/kvm not present; falling back to TCG" >&2
  RUN_ARGS+=(-e OPENWRT_VM_ACCEL=tcg)
fi

for var in OPENWRT_IMAGE_URL OPENWRT_VM_ACCEL OPENWRT_VM_CPU QEMU_KVM_IRQCHIP OPENWRT_VM_GUEST_PORT; do
  if [ -n "${!var:-}" ]; then RUN_ARGS+=(-e "$var"); fi
done

if [ -n "${OPENWRT_IMAGE:-}" ]; then
  img="$(readlink -f "$OPENWRT_IMAGE")"
  RUN_ARGS+=(-v "$img:/input/openwrt-image:ro" -e OPENWRT_IMAGE=/input/openwrt-image)
fi

docker run "${RUN_ARGS[@]}" "$TAG"
