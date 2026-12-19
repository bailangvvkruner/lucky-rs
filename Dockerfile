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
