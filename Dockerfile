# syntax=docker/dockerfile:1
# Build a fully static x86_64 Linux (musl) binary + run both e2e suites in Docker.
# The io_uring data plane auto-detects; under the default Docker seccomp profile it falls back to Tokio/epoll.
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev perl make gcc g++
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY config ./config
COPY src ./src
# src/api and src/proxy include_str!/include_bytes! defaults from the Go
# reconstruction's data directory; they must be in the build context.
COPY restored-go/data ./restored-go/data
COPY examples ./examples
RUN rustup target add x86_64-unknown-linux-musl \
 && cargo build --release --target x86_64-unknown-linux-musl --bin lucky-rs --example h3_client

FROM node:22-alpine AS e2e
WORKDIR /src
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/lucky-rs /src/target/release/lucky-rs
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/examples/h3_client /src/target/release/h3_client
COPY web ./web
COPY tests ./tests
ENV LUCKY_BIN=/src/target/release/lucky-rs \
    H3_CLIENT=/src/target/release/h3_client
CMD ["sh", "-c", "node tests/e2e.mjs && node tests/e2e-http3.mjs"]

FROM node:22-bookworm-slim AS vm-test
# System-level OpenWrt x86_64 VM smoke test. QEMU and e2fsprogs live in this
# image; the Docker host only needs Docker and optionally /dev/kvm for KVM
# acceleration (without it the guest runs under TCG). Build/run with
# scripts/docker-vm-test.sh.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates e2fsprogs gzip qemu-system-x86 qemu-system-arm \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/lucky-rs /opt/lucky-rs/lucky-rs
COPY web ./web
COPY scripts/openwrt/lucky.init ./scripts/openwrt/lucky.init
COPY scripts/test-openwrt-vm.mjs ./scripts/test-openwrt-vm.mjs
ENV LUCKY_BIN=/opt/lucky-rs/lucky-rs \
    LUCKY_WEB_DIR=/src/web \
    OPENWRT_VM_CACHE=/cache
VOLUME ["/cache"]
CMD ["node", "scripts/test-openwrt-vm.mjs"]

FROM alpine:3.20 AS runtime
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /opt/lucky-rs
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/lucky-rs /usr/local/bin/lucky-rs
COPY web ./web
ENV LUCKY_DATA_DIR=/data \
    LUCKY_WEB_DIR=/opt/lucky-rs/web \
    LUCKY_LISTEN=0.0.0.0:16601 \
    RUST_LOG=info
VOLUME ["/data"]
EXPOSE 16601/tcp 16601/udp
ENTRYPOINT ["/usr/local/bin/lucky-rs"]
