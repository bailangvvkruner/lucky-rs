#!/bin/bash
# Native release build (glibc) using the workspace Rust toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/build-env.sh
cargo build --release "$@"
ls -lh target/release/lucky-rs
