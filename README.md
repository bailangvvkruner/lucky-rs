# lucky-rs

A Rust rewrite of the Lucky 3.10.0 reverse proxy / DDNS / network toolbox.

**Branches**: `main` is this Rust rewrite. The standalone Go reconstruction of the same Lucky 3.10.0 backend lives on the **`restored-go` branch** (73 Go files, 25 official modules including Docker management, `GO_BIN=go ./build.sh`, `go test ./...`, 27 behavioural E2E suites — clone it directly, it needs no Rust tree); its static binary is published as `lucky-restored-go-linux-amd64` in the release assets.
The default web console is the complete official Lucky Vue SPA live build (238 JS chunks synced from the official 16601 frontend server, including DockerManagement) served at `/` and `/lucky/`; the pure-Rust **Yew / WebAssembly** SPA in `wasm-ui/` remains available at `/lucky/wasm/`. The backend is an Axum + Tokio + Hyper control plane with an io_uring / Quinn data plane, designed for static builds on OpenWrt and for low-latency, real-time hot reload.

## Highlights

- **High performance**: hybrid data plane — eligible plain HTTP/1.1 rules run on a **Linux io_uring (monoio) thread-per-core, SO_REUSEPORT** engine with a lean HTTP/1.1 codec (inline header spans, no per-request `HeaderMap`), precompiled upstream metadata, reusable per-connection request/response buffers, `openat2(RESOLVE_BENEATH)` file resolution, and zero-copy `sendfile(2)` for file bodies ≥4 KiB; TLS/H2/H3, HTTPS upstreams and other web-service types run on the Tokio + Hyper + Quinn stack. Both paths use lock-free `ArcSwap` config snapshots and precompiled rule/subrule hot-path data (`TCP_NODELAY`, keep-alive, streaming bidirectional bodies, WebSocket/Upgrade tunneling).
- **HTTP/3**: set `EnableTLS: true` + `Http3: true` on any web service rule; TLS 1.3-only QUIC endpoint (ALPN `h3`) shares the same proxy/file/text/auth/IP-filter handler as HTTP/1.1/2 on the same port. Advanced transport features: 0-RTT early data (non-idempotent requests arriving in 0-RTT are rejected with HTTP `425 Too Early`), Retry address validation with configurable token lifetime, BBR/CUBIC/NewReno congestion control, UDP GSO/GRO and PMTU discovery, ACK-frequency extension, keep-alive/idle timers, large flow-control windows, HTTP/3 greasing, extended CONNECT and DATAGRAM negotiation, and optional qlog capture. Enabling/disabling `Http3` or changing TLS settings hot-reloads without restarting the TCP listener; removing the rule closes its QUIC endpoint.
- **io_uring hot reload**: the io_uring engine is selected per rule automatically (`monoio::utils::detect_uring()`); `LUCKY_IO_URING=0` disables it and forces Tokio/epoll. Reloading a rule swaps its `ArcSwap` handle in place without rebinding; deleting/disabling a rule stops its worker threads, drains in-flight accept cancellations, shuts down duplicated client fds (`shutdown(SHUT_RDWR)`) and closes the listening fds before returning from reload. Eligible plain HTTP/1.1 reverse-proxy/file/text/redirect rules run on io_uring; TLS/H2/H3 and the remaining control-plane web-service types stay on the Hyper stack. The io_uring `textoutput` path renders `{ClientIP}`/`{RemoteIP}`/`{time}` per request just like the Hyper path.
- **Real-time hot reload**: every admin mutation persists `lucky.json` atomically and broadcasts a new `RootConfig` version. A file watcher notices external edits to `lucky.json` (debounced 150 ms, serialized with writes) and reloads without restart.
- **Web reverse proxy** (`webservice`): reverse proxy (HTTP/HTTPS, WebSocket upgrade, HTTP/2 upstreams, streaming, automatic proxy headers, custom request headers, WOL), file server with directory listing/range/ETag/mounts, text output with variables, redirect, subrules + groups, Basic Auth, WebAuth cookie sessions, IP/UA filters, **backend pools** (weighted round-robin/least-connections/random, HMAC-signed sticky sessions, retries, passive + active health checks, live status/errors), **client identity engine** (global/custom/direct modes, trusted proxy CIDR + header chains, rule matching + preview API with optimistic-concurrency revision), per-rule/subrule rate/concurrency/404 limits, dynamic target-port proxy, request/response logs, Nginx-style configuration compiler, and structured hot-reloadable configuration (full original rule/subrule option surface including auth, TLS/HTTP3, timeout, ECH and ProxyProtocol fields). The original Lucky option surface is exposed by the WASM editor (basic / performance & limits / global auth / display / JSON tabs for rules; route / reverse proxy / Nginx / client IP / access control / auth / security / WebAuth / performance / logs / timeouts / backend pool / JSON tabs for subrules) and the API accepts the original frontend payload helpers (`BackendPoolEdits` / `BackendPoolConfig` / `custom-configuration/check` / `edit-snapshot`).
- **Official Vue console (default) + Rust WASM console**: the complete official Lucky Vue SPA live build synced from the official 3.10 frontend server (238 JS chunks, 380 official asset files plus 3 optional WASM files = 383 files under `web/static/`, including `lucky_main-BgJxAnwy.js`, the Docker management panel and locale + WOFF2 assets) is shipped under `web/static/` and served by default at `/`, `/lucky`, `/lucky/`, `/lucky/official/`; the official UI acceptance suite runs **109/0** (38 route states, 18 UI flows, 53 screenshots, including the live `#/docker` console) and the root-path smoke runs **35/0** across every module page. The pure-Rust Yew SPA in `wasm-ui/` (compiled into `web/static/wasm/`, eight working pages, RSA-2048 login, WebSocket PTY terminal) remains available at `/lucky/wasm/` and is covered by `tests/ui-e2e.mjs` (49/0).
- **Full module parity (T1–T17 + restored-go behavioural alignment; 151/162 fixture parity (11 diffs: environment/runtime state plus the intentional 25th Docker module), 0 rust errors; official Vue console 109/0 acceptance; restored-go 27/27 suites, 0 failed; Rust 19 E2E suites 4,736/0)**: the Rust backend implements the complete recovered official 3.10 API surface and runtime behavior: Web Service (112 admin routes, reverse proxy HTTP/HTTPS/H2/H3/WebSocket, SNI passthrough, static/CGI/redirect/text handlers, WebAuth/Basic Auth, response cache, backend pools, file manager, statistics/rule logs), DDNS (all 26 providers, IPv4/IPv6 sources, scheduler, router adapters, webhooks, LKCF v2), SSL/ACME (certificate mappings, hot TLS reload, HTTP-01 issuance, ZIP export), FTP/FTPS (real daemon with TLS, virtual mounts), WebDAV (PROPFIND/GET/PUT/COPY/MOVE/LOCK, range GET, TLS), Port Forward (real TCP/UDP forwarding), STUN (real client/server relay), WOL (magic packets, devices/groups/service, SSH), Cron (all schedule types 0–10, shell/webhook/sleep/backup jobs, boot/lucky-start baseline), StorageManagement + LocalPathBrowser (real filesystem ops, store mounts, AliyunPan mockable auth), LogsCenter (real NDJSON files, rotation/retention/zstd/ZIP/backup), WebTerminal (real local PTY + telnet WebSocket sessions, SFTP), IPDB (local IPv4/IPv6 databases, mockable updates), IPFilter (IPv4/IPv6/CIDR/range rules, real proxy gating, LevelDB-compatible storage + LKCF, port-trap TCP capture/auto-ban/webhook), IngressProtection (config/manifests/history/runtime accounting), SecurityGroups (CRUD/bindings/OAuth users/password hashes), EventCenter + MessageChannels (real event intake/dispatch, 12 channel types, webhooks/action executors), NativePasskey/WebAuthn (real ES256/RS256 enrollment + assertions), ThirdPartyAuthManager (real OIDC/OAuth code-token-userinfo flow, 2FA/TOTP, temp tickets), LuckyID (apps/bindings/login bans with login-path enforcement), IconLib, LuckyPanel/LightPanel, firewall status, and the first-class Docker management module (25th module). A behavioral Go reconstruction of the closed-source backend lives under `restored-go/` (G1–G25; 619/619 official routes audited) and is the behavioural specification used to validate the Rust rewrite: all 27 `restored-go/test/e2e_*.mjs` suites pass against the static Rust musl binary (and against the Go binary itself) with **0 failed**.
- **Docker management (real Engine API, 25th module)**: native Docker Engine integration over the Unix socket (configurable via `/lucky/api/docker/config`) covering the live official panel end-to-end: container list/inspect/create/start/stop/restart/pause/remove/rename, **edit-and-recreate** with env/image/ports/volumes/network/restart-policy merge and `request_key` idempotency, logs, live/cached stats, processes, labels, **container file manager** (list/read/download/write/upload/mkdir/touch/rename/chmod/delete/copy/search/resolve-link/preview/compress/decompress async via Docker exec + archive API), container groups/sort preferences, images list/inspect/pull/remove/tag/history/tags, networks create/list/inspect/delete, volumes create/list/delete/export/import plus **volume backups** (async queue, list/download/upload/restore/delete via helper container/archive gzip), **Compose** (projects, config read/save with sha256 revision conflict detection, preflight validation, discover, deploy/up/down/start/stop/restart async tasks with YAML parsing via serde_yaml, ps/logs, backups/download/upload/restore/import, Dockerfile read/save), tasks, monitor, prune, registry mirrors/credentials and settings paths.
- **换底层镜像 / image upgrade pipeline (real, no stubs)**: `upgrade-check` + `upgrade-check-metadata` compute the local `RepoDigests` digest, query the daemon's `GET /distribution/{name}/json` registry manifest digest, and detect **container image drift** (containers still running an older image after the tag was repointed, matched via `Config.Image` because Docker rewrites `Container.Image` to the image ID); `upgrade-status` returns the per-image-id cache in the shape the live panel reads; `upgrade-check-ws` streams `progress`/`complete`/`cancelled` events with `{ClientIP}`-style tickets; `upgrade-plan` returns `schema_version:1` + `revision` + `plan_revision` + per-container `upgrade`/`rebuild` rows (self-container flagged); `upgrade-containers-async` pulls the target image, recreates each container through the edit/recreate engine (preserving env, binds, user-defined networks, labels, ports and restart policy), reports `upgraded`/`rebuilt`/`skipped`/`failed` rows plus `old_image_ids`, and marks the Lucky self-update case `skipped` (`self_container_requires_manual_restart`) instead of killing the admin process. Backup tags use the official `repo:tag_YYYYMMDD_<8hex>_luckydocker` naming so the panel recognises/restores them. Container edit also pulls a missing target image before touching the old container (`code:"image_pull_failed"` leaves it intact).
- **Advanced image operations (real, no stubs)**: `images/build` (inline Dockerfile/Files context or tar/base64 context, build args/labels/target/nocache/pull), `images/build-from-zip` (built-in ZIP reader with stored/deflate entries), `images/build-from-git` (daemon remote git context), `images/import` (rootfs tar → `fromSrc=-`), `images/load` (docker save archive, multipart or raw), `images/push` (registry auth header, honest daemon error when the registry is unreachable), `images/{key}/filesystem` (browse image layers through a temporary container + archive API listing) and `?download=1` streaming `GET /images/{key}/get` as a real `application/x-tar` download (no buffering); request body limit raised to 1 GiB for these uploads. Verified by `tests/e2e-docker.mjs` **106/0** (API against the real daemon, including build v1 → container → rebuild v2 → check → plan → execute → recreated container on the new image with binds/env/network preserved) and `tests/ui-docker-e2e.mjs` **50/0** (Chromium driving the live official panel: edit/recreate, file manager, logs, processes, volume create+backup manager, Compose deploy, and the full **镜像升级** flow 检查更新 → 镜像升级 → 升级容器 → 确认容器更新计划 → 按此计划更新).
- **Compatibility**: API is exposed at `/lucky/api` and `/api`; original Lucky API shapes are preserved so both the WASM console and external scripts work. Login supports RSA-2048 challenge/response (with chunked PKCS#1 v1.5 for large payloads), `openToken` header/query, admin tokens, temp access tickets, token revocation on logout. Unauthenticated API calls return HTTP 200 `{"ret":-1,"msg":"login invalid"}`; wrong `openToken` returns HTTP 403 `{"msg":"OpenToken error","ret":-1}`. Unknown API paths return HTTP 404 `"Are you ok？"` instead of SPA HTML.
- **Admin helpers**: file manager for file server rules, local path browser (list/read/stat/mkdir/rename/delete), config export ZIP, logs, status + WebSocket gzip stream, host process/connection inspection.

## Build

All compilation is intended to run in separate Docker containers; the repository itself only keeps sources, fixtures and extracted release binaries under `dist/`.

### Docker (primary, no local Rust toolchain)

```bash
./scripts/docker-build.sh          # builds static musl image + exports dist/lucky-rs-linux-x86_64-musl (UPX-packed when upx is available)
./scripts/docker-e2e.sh            # builds e2e image and runs core + HTTP/3 suites inside Docker
./scripts/docker-vm-test.sh        # boots OpenWrt x86_64 in QEMU inside Docker and smoke-tests lucky-rs (KVM when /dev/kvm is available)

docker build --target runtime -t lucky-rs .
docker run -p 16601:16601 -p 16601:16601/udp -v lucky-data:/data lucky-rs
```

### Rust WASM UI build

The WASM assets are prebuilt in `web/static/wasm/`; rebuild them only when editing `wasm-ui/`:

```bash
# inside a Rust container with the wasm target and wasm-bindgen CLI
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130   # or download the matching release binary
cd wasm-ui
cargo build --release --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript \
  --out-dir ../web/static/wasm --out-name lucky_wasm \
  target/wasm32-unknown-unknown/release/lucky_wasm.wasm
cp style.css ../web/static/wasm/style.css
```

`wasm-ui/Cargo.lock` is committed for reproducible builds (Yew 0.21, wasm-bindgen 0.2.130, web-sys/js-sys 0.3.107, gloo-net 0.6, rsa 0.9, vt100 0.15). The backend serves `/lucky/static/wasm/*` with `no-cache` so a rebuilt UI is picked up immediately.

`docker-build.sh` / `docker-e2e.sh` / `docker-vm-test.sh` talk to the mounted Docker daemon (`DOCKER_HOST=unix:///var/run/docker.sock` by default). Build layers and Cargo caches live in the Docker daemon, not in `target/`.

### OpenWrt x86_64 VM system test (Docker; KVM optional)

`./scripts/docker-vm-test.sh` builds the `vm-test` target (`node:22-bookworm-slim` + `qemu-system-x86` + `e2fsprogs`) and runs `scripts/test-openwrt-vm.mjs` inside the container. The Docker host only needs Docker and, for hardware acceleration, a usable `/dev/kvm` (VT-x/AMD-V + the host kernel's `kvm_intel`/`kvm_amd` modules); QEMU itself is never installed on the host. The wrapper passes `--device /dev/kvm` automatically when possible and falls back to TCG when it is absent; inside the guest, KVM runs with `kernel-irqchip=split` (required on nested-KVM hosts).

The test downloads and caches an OpenWrt x86_64 combined image (default OpenWrt 24.10.4; override with `OPENWRT_IMAGE=/path/to/openwrt.img[.gz]` or `OPENWRT_IMAGE_URL=...`), injects `dist/lucky-rs-linux-x86_64-musl`, `web/` and `scripts/openwrt/lucky.init` through an ext4 share disk, starts the procd service, and verifies `/LoginPageConfig` plus the official UI served from `/etc/lucky-web`. Use `OPENWRT_VM_ACCEL=kvm|tcg` to force an accelerator and `OPENWRT_VM_KEEP=1` to keep the serial log/workdir on failure.

Non-native targets: x86 KVM cannot accelerate aarch64. Raspberry Pi / ARM / RISC-V validation stays on the existing static `qemu-user` path (`qemu-aarch64-static`, `qemu-arm-static`, `qemu-riscv64-static`) or real hardware; `qemu-system-arm` is included in the `vm-test` image for optional TCG full-system experiments.

### Release profile and binary size

The release profile uses `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"` and `strip = true` to keep full data-plane throughput. Prebuilt Linux artifacts are published at [Release v3.10.0-rs](https://github.com/bailangvvkruner/lucky-rs/releases/tag/v3.10.0-rs): `lucky-rs-linux-x86_64-musl` (+ `.raw`), `lucky-rs-linux-aarch64-musl`, `lucky-rs-linux-armv7-musleabihf`, `lucky-rs-linux-riscv64-musl`, `lucky-restored-go-linux-amd64` and `SHA256SUMS.txt`.

The final uncompressed static musl ELF is **34,562,368 bytes (~33.0 MiB)** (`dist/lucky-rs-linux-x86_64-musl.raw`, SHA-256 `077aa4fc57d35f235b07f7a36c202be3b34fb260af23b232482c82b29ef62a71`). `upx --best --lzma` (UPX 5.3.1) packs the deployable `dist/lucky-rs-linux-x86_64-musl` to **9,437,668 bytes (~9.0 MiB, 27.31% of raw)** (SHA-256 `7b23c73db2f4dcec57dde29b13e3ce9a48845a90cde3759028a5c1deddae48c6`, `upx -t` OK). The raw binary is preserved alongside it for benchmarking or maximum startup speed; set `LUCKY_UPX=0` to skip packing in `scripts/docker-build.sh`. Measured spawn-to-ready time on this 2 vCPU container (fresh data dir, first `/LoginPageConfig` 200, median of 3): **777 ms raw**, **1,912 ms UPX**; after startup there is no steady-state throughput penalty. LogsCenter zstd compression/decompression is statically linked through the Rust `zstd` crate, so the static binary has no `libzstd.so.1` runtime dependency. An earlier `opt-level = "s"` trial shrank the ELF by ~28% but lost ~19% on the HTTP/1.1 text fast-path benchmark (84k → 67k req/s), so it was not kept. Idle RSS on this container (fresh data dir, `/LoginPageConfig` ready + 400 ms): **25,396 kB (~24.8 MiB) raw** (`RssAnon` 5,448 kB, `RssFile` 19,948 kB) and **25,272 kB (~24.7 MiB) UPX** (`RssAnon` 11,688 kB, UPX unpack buffer `RssShmem` 13,572 kB); this remains below restored-go (~29 MiB) and the official binary (~103 MiB). The idle working set benefits from lazy parsing of large embedded JSON catalogs and is not pre-touched by web assets.

### Runtime distro compatibility

`dist/lucky-rs-linux-x86_64-musl` is a fully static musl executable (no PT_INTERP, no glibc dependency, no dynamic `libzstd`), so the same binary runs on both glibc and musl userlands. The static distro layout was validated earlier via Docker against each distro with the default seccomp profile (HTTP admin/UI/API, `openToken` status + an HTTP/3 TLS rule request):

- `alpine:3.20` (musl)
- `ubuntu:20.04`, `ubuntu:22.04`, `ubuntu:24.04` (glibc)
- `debian:12-slim`, `debian:13-slim` (glibc)

All six passed. The workspace container's Docker daemon is reachable again (Engine 29.6.1, API 1.55); the final artifacts are built directly with `scripts/build-openwrt.sh` + UPX and verified natively, while `Dockerfile` and `scripts/docker-*` remain for daemon-enabled hosts. The prebuilt `lucky-rs:runtime` image has not yet been rebuilt with the final binary. A dynamically linked glibc build is not shipped because it would not run on Alpine; only the static musl artifact is distributed. Prebuilt artifacts cover `x86_64` (OpenWrt x86 / generic PC) and, via `scripts/build-cross.sh`, static `aarch64` (Raspberry Pi 3/4/5 64-bit), `armv7` (Pi 2/3/4 32-bit) and `riscv64` binaries; see [Cross-compiling for Raspberry Pi / ARM / RISC-V](#cross-compiling-for-raspberry-pi--arm--riscv). The data plane auto-detects io_uring: when `io_uring_setup` is available it uses monoio, and in containers whose seccomp blocks io_uring (including the default Docker profile) it transparently falls back to Tokio/epoll. HTTP/3 needs UDP access to the listen port. To exercise io_uring inside Docker, start the container with `--security-opt seccomp=unconfined`; the host kernel must have io_uring enabled (`kernel.io_uring_disabled=0`).

### Benchmarks (final static musl raw artifact)

Measured on the T17 final `dist/lucky-rs-linux-x86_64-musl.raw` binary, 2 vCPU / ~8.2 GiB RAM Linux x86_64 container, loopback networking. Those T17 benchmark runs used the Tokio/epoll fallback because the container seccomp profile at that time blocked `io_uring_setup`. The data plane now auto-detects io_uring; in the current workspace container (seccomp disabled) `LUCKY_IO_URING=1` enables monoio thread-per-core workers, and `LUCKY_IO_URING=0` forces Tokio/epoll. All 19 Rust E2E suites and the 27 restored-go suites were re-run against the final static binary with io_uring auto-detection active.

HTTP/1.1 admin/static server (`tests/bench.mjs`, 64 keep-alive connections, 5 s, 34k+ requests per run):

| Target | Requests | Errors | RPS | Latency p50 | Latency p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `/lucky/manifest.webmanifest` | 32,523 | 0 | **6,502** | 8.22 ms | 31.48 ms |
| `/lucky/` (WASM console HTML + assets) | 32,578 | 0 | **6,512** | 8.20 ms | 27.60 ms |

HTTP/3 QUIC (`examples/h3_bench`, 16 persistent connections, 2 s per workload):

| Workload | Requests | Errors | RPS | Payload / notes |
| --- | ---: | ---: | ---: | --- |
| textoutput | 33,046 | 0 | **16,517** | 165 KB total |
| fileServer 8 KiB file | 17,002 | 0 | **8,497** | 139.28 MB in 2.00 s (~69.6 MB/s) |
| reverseproxy | 8,800 | 0 | **4,396** | local Node.js HTTP/1.1 upstream; upstream/client-bound |

Startup (spawn to first admin HTTP 200, fresh data dir, median of 3, current final artifact): raw **777 ms**, UPX **1,912 ms**. SHA-256: `lucky-rs-linux-x86_64-musl.raw` `077aa4fc57d35f235b07f7a36c202be3b34fb260af23b232482c82b29ef62a71`; `lucky-rs-linux-x86_64-musl` `7b23c73db2f4dcec57dde29b13e3ce9a48845a90cde3759028a5c1deddae48c6`; `h3_client` `06b30688816bae4cfe45162391763e3c3c9e39b59da5c6609efe899e1f90b69f`; `h3_bench` `0dbc9699195e191b5c97f1761d9bf1240fb22aeca8a25beba2dc61dd00a77e9f`. Reproduce with `LUCKY_LISTEN=127.0.0.1:19652 LUCKY_DATA_DIR=/tmp/bench-data LUCKY_WEB_DIR=./web node tests/bench.mjs http://127.0.0.1:19652/lucky/ 64 5` and `cargo build --release --example h3_bench`.

### Local toolchain (legacy fallback)

If Docker is unavailable, `./scripts/build.sh` sources `scripts/build-env.sh` and builds `target/release/lucky-rs` with the local toolchain at `/workspace/luajit-arena/tools/...`; `./scripts/build-openwrt.sh` builds static musl via Zig. These paths are retained for offline recovery only.

### OpenWrt / static musl x86_64

The OpenWrt target is a fully static musl executable (no libc dependency):

```bash
./scripts/build-openwrt.sh
# -> target/x86_64-unknown-linux-musl/release/lucky-rs
file target/x86_64-unknown-linux-musl/release/lucky-rs   # statically linked
```

This uses Zig (`zig cc -target x86_64-linux-musl`) as C compiler/linker for `ring` and the final link; install Zig in your build environment if not already present. Copy the binary and web assets to the router:

```sh
scp target/x86_64-unknown-linux-musl/release/lucky-rs root@192.168.1.1:/usr/bin/
scp -r web root@192.168.1.1:/etc/lucky-web
scp scripts/openwrt/lucky.init root@192.168.1.1:/etc/init.d/lucky
ssh root@192.168.1.1 'chmod +x /usr/bin/lucky-rs /etc/init.d/lucky && /etc/init.d/lucky enable && /etc/init.d/lucky start'
```

`scripts/openwrt/lucky.init` passes `-cd /etc/lucky -web /etc/lucky-web` and sets `LUCKY_DATA_DIR` / `LUCKY_WEB_DIR`; pass `-cd` / `-web` manually if your firmware layout differs. Add a firewall redirect for port 16601 if WAN/LAN access to the admin UI is desired.

### Cross-compiling for Raspberry Pi / ARM / RISC-V

`scripts/build-cross.sh` builds fully static musl binaries for ARM and RISC-V Linux boards (OpenWrt, Raspberry Pi OS, Armbian, ...). It uses Zig as the cross C compiler and rustc's bundled `rust-lld` as the linker, so no distro cross-toolchain is required:

```bash
rustup target add aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf riscv64gc-unknown-linux-musl
./scripts/build-cross.sh aarch64 armv7 riscv64   # or: ./scripts/build-cross.sh (all targets)
```

| Target name | Rust target | Artifact in `dist/` | Typical hardware |
| --- | --- | --- | --- |
| `aarch64` | `aarch64-unknown-linux-musl` | `lucky-rs-linux-aarch64-musl` | Raspberry Pi 3/4/5 (64-bit), arm64 OpenWrt |
| `armv7` | `armv7-unknown-linux-musleabihf` | `lucky-rs-linux-armv7-musleabihf` | Raspberry Pi 2/3/4 (32-bit), armv7 OpenWrt |
| `riscv64` | `riscv64gc-unknown-linux-musl` | `lucky-rs-linux-riscv64-musl` | RISC-V 64 boards |
| `x86_64` | `x86_64-unknown-linux-musl` | `lucky-rs-linux-x86_64-musl` | OpenWrt x86, generic PC |

Notes:
- `armv7` binaries are compiled for ARMv7-A with NEON/VFPv4 (`-mcpu=cortex_a7`), matching Raspberry Pi 2/3/4 32-bit and armv7 OpenWrt. Raspberry Pi 1 / Zero (ARMv6) is not supported by this target.
- `scripts/zig-cross-cc.sh` wraps `zig cc` for a given `LUCKY_ZIG_TARGET` and drops GCC-only architecture flags (`-march/-mabi/-mfpu/-mfloat-abi`) that Zig's `cc` driver rejects; `scripts/rust-lld-cross.sh` links the final static binary with rustc's bundled `rust-lld`.
- Pass `ZIG=/path/to/zig` if Zig is not on `PATH`, and `NO_DIST=1` to keep artifacts only under `target/<triple>/release/`. `LUCKY_ZIG_ARM_CPU` overrides the armv7 CPU model (default `cortex_a7`).
- `x86_64` uses the release profile's fat LTO. `aarch64` and `armv7` are built with thin LTO (`CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`) so peak RSS stays inside an 8 GiB build host without swap (fat LTO for aarch64 was OOM-killed on this host during the final parity rebuild). `riscv64` is built by `scripts/build-cross.sh` with LTO disabled, the `ring` crate at `opt-level=0` and ring's C crypto forced to `-O3`: this works around a rustc/LLVM riscv64 miscompilation of ring's Rust glue at opt-level >= 1 (TLS handshake records fail with bad MAC; reproduced with an isolated rustls server and fixed by the override). The riscv64 target also needs `-C target-feature=+crt-static` (applied automatically by the script).
- The binaries are self-contained (no PT_INTERP, no glibc/libzstd dependency); copy the binary plus `web/` assets to the device, e.g. `scp dist/lucky-rs-linux-aarch64-musl root@pi:/usr/bin/lucky-rs`, `scp -r web root@pi:/etc/lucky-web`, and run with `LUCKY_WEB_DIR=/etc/lucky-web LUCKY_DATA_DIR=/etc/lucky lucky-rs`.
- On an x86_64 host you can verify a cross binary with qemu-user: `qemu-aarch64-static dist/lucky-rs-linux-aarch64-musl --version` (`qemu-arm-static`, `qemu-riscv64-static`). The final aarch64, armv7 and riscv64 builds (all rebuilt in the remote Docker builder) were each exercised under qemu-user (`qemu-aarch64-static`, `qemu-arm-static`, `qemu-riscv64-static`) with the restored-go core and g25 E2E suites (49 + 183 checks each, 0 failed).

## Run

```bash
./target/release/lucky-rs -cd /var/lib/lucky
```

Environment variables:

| Variable | Meaning |
| --- | --- |
| `LUCKY_DATA_DIR` | Data directory (contains `lucky.json` and `certs/`) |
| `LUCKY_WEB_DIR` | Directory containing `index.html` and `static/` |
| `LUCKY_LISTEN` | Admin listen address override, e.g. `0.0.0.0:16601` |
| `LUCKY_TLS=1` | Serve admin UI over HTTPS (self-signed cert generated into `certs/admin.{crt,key}`) |
| `LUCKY_TLS_CERT` / `LUCKY_TLS_KEY` | Custom admin TLS cert/key PEM paths |
| `LUCKY_HTTPS_LISTEN` | Optional extra HTTPS admin listener address (sidecar TLS listener; e.g. `0.0.0.0:16602`) sharing the same router and self-signed/configured admin certificate |
| `LUCKY_ADMIN_PASSWORD` | Initial admin password when creating a new `lucky.json` (default `lucky`) |
| `RUST_LOG` | Tracing filter (`info`, `debug`, ...) |
| `LUCKY_IO_URING` | io_uring data plane control: unset = auto-detect; `0`/`off`/`false`/`no`/`disable` forces Tokio/epoll; `1`/`on`/`force` logs a warning if unavailable and falls back |
| `LUCKY_URING_WORKERS` | io_uring worker threads per eligible listener (default `available_parallelism().clamp(1, 4)`, max 16) |
| `LUCKY_HTTP3_CC` | QUIC congestion control: `bbr` (default), `cubic`, or `reno` |
| `LUCKY_HTTP3_IDLE_SECS` | QUIC idle timeout in seconds (default 30) |
| `LUCKY_HTTP3_KEEPALIVE_SECS` | QUIC keep-alive interval in seconds (default 5) |
| `LUCKY_HTTP3_RETRY` | Send QUIC Retry address-validation tokens (default true) |
| `LUCKY_HTTP3_RETRY_TOKEN_SECS` | Retry token lifetime in seconds (default 15) |
| `LUCKY_HTTP3_GSO` | Enable UDP GSO/GRO segmentation offload (default true) |
| `LUCKY_HTTP3_DATAGRAM` | Enable HTTP/3 DATAGRAM negotiation and QUIC datagram buffers (default true) |
| `LUCKY_HTTP3_QLOG_DIR` | Directory for per-listener qlog traces (`lucky-http3-<port>.sqlog`); unset = disabled |

CLI: `-cd`, `--config-dir`, `-c` set the config directory.

## DDNS providers

All 26 providers in Lucky's catalog are implemented. The [`dns-update`](https://crates.io/crates/dns-update) 0.6.6 crate (Stalwart Labs, Apache-2.0 OR MIT; 70+ provider implementations) drives the RRSet cloud providers: `alidns`, `baiducloud`, `desec`, `godaddy`, `huaweicloud`, `namecom`, `namesilo`, `porkbun`, `spaceship`, `tencentcloudV3`, `vercel`, `volcengine`. Built-in handlers cover providers whose IP-update semantics are not a plain RRSet API: `cloudflare` (proxy flag), `duckdns`, `freemyip`, `dynv6`, and `callback` webhooks. Direct native handlers cover the remaining providers with their own auth/signing and record semantics: `aliesa` (Alibaba Cloud ESA RPC HMAC-SHA1, combined `A/AAAA` record with dual-stack value merging), `edgeone` (Tencent Cloud TC3-HMAC-SHA256), `dnsla` (HTTP Basic), `dnspod` / `dnspodcom` (DNSPod CN / international token APIs), `dynadot` (dynamic password `set_ddns`), `dnshe` (DNSHE Free Domain API v2 with `X-API-Key`/`X-API-Secret`), `jdcloud` (JD Cloud `JDCLOUD2-HMAC-SHA256` V4-style signing), and `west` (West.cn API v2 with MD5 token and GBK form encoding). Every handler supports `DNS.Host` / `DNS.Scheme` endpoint overrides for local fake-server testing. The crate is vendored under `vendor/dns-update/` with a one-line TLS feature patch (`reqwest/native-tls` → `reqwest/rustls-no-provider`) so the OpenWRT static musl build uses the same rustls + ring stack as the rest of lucky-rs instead of OpenSSL or aws-lc; see `vendor/dns-update/PATCHES.md`.

Provider credentials use Lucky's existing `DNS.ID` / `DNS.Secret` fields in `lucky.json` (`DNS.Region` optional for Huawei Cloud / Tencent Cloud / Alibaba Cloud / Volcengine / JD Cloud). The WASM DDNS drawer exposes the full 26-provider Lucky catalog with per-provider credential labels and writes the same shape, so existing Lucky configs remain editable. To verify all handlers without external network access, the core e2e suite points every provider at the local mock upstream via `DNS.Host` / `DNS.Scheme`: Volcengine exercises the crate's `ListZones` → `ListRecords` → `DeleteRecord` → `CreateRecord` flow, and each of the nine direct-handler providers exercises record lookup, update and create with assertions on paths, credentials/signature headers and request payloads.

## Tests

End-to-end suites use Node built-ins only (no npm dependencies), spawn temporary servers with fresh data dirs, and exercise real HTTP/WebSocket/UDP/TLS/PTY/filesystem fixtures. Current counts on the release build:

| Suite | Assertions | Coverage |
| --- | ---: | --- |
| `tests/e2e.mjs` | 345/0 | core auth/config/status/WS/SSL/STUN/DDNS/proxy/WASM assets/UI/HTTP3 (Docker checks skipped when daemon unavailable: set `DOCKER_HOST=unix:///tmp/no-docker.sock`) |
| `tests/e2e-docker.mjs` | 106/0 | real Docker Engine API: containers/edit-recreate/logs/stats/processes/file manager, images/networks/volumes, volume import-export/backup/restore, Compose up/rebuild/down/config/backups/restore, tasks, nodes (temp containers only; skips if socket missing) |
| `tests/e2e-http3.mjs` | 30/0 | HTTP/3 text/proxy/file/HEAD/range/basic-auth, TLS fallback, hot enable/disable, QUIC shutdown, qlog, transport env |
| `tests/e2e_ssl.mjs` | 161/0 | SSL certificates, ACME HTTP-01 with local JWS-verified CA, mappings, hot TLS reload, LKCF |
| `tests/e2e-ftpserver.mjs` | 136/0 | real FTP/FTPS daemon, virtual mounts, TLS, commands, logs |
| `tests/e2e-webdav.mjs` | 174/0 | real WebDAV server, methods, range, auth, mounts, store mounts, hot reload |
| `tests/e2e-iconlib.mjs` | 51/0 | icon sources/browse/proxy/cache/logs |
| `tests/e2e-misc.mjs` | 404/0 | LuckyPanel/LightPanel, frontend preferences, login appearance, webservice extras, statistics, CGI, rule logs, tips |
| `tests/e2e-storage.mjs` | 172/0 | StorageManagement + LocalPathBrowser, filesystem safety, persistence |
| `tests/e2e-cron.mjs` | 195/0 | Cron schedules/types 0–10, shell/webhook jobs, boot/lucky-start, restart persistence |
| `tests/e2e-l4-wol.mjs` | 199/0 | real TCP/UDP port forwarding, STUN, WOL packets/devices/groups/service, LKCF |
| `tests/e2e-ddns.mjs` | 414/0 | DDNS CRUD/order/IP sources/provider mocks/scheduler/webhooks/routers/LKCF |
| `tests/e2e-logscenter.mjs` | 320/0 | LogsCenter NDJSON/rotation/retention/zstd/ZIP/backup/query/hot reload |
| `tests/e2e-webterminal.mjs` | 174/0 | WebTerminal config/tickets/real PTY/telnet/attach/SFTP/temp tickets |
| `tests/e2e-ipfilter.mjs` | 304/0 | IPFilter rules/bans/IPv6/CIDR/range/proxy gating/port-trap/LevelDB+LKCF/webhook |
| `tests/e2e-protection.mjs` | 502/0 | IPDB (155), IngressProtection (169), SecurityGroups (176) |
| `tests/e2e-webservice.mjs` | 360/0 | reverse proxy HTTP/WS/TLS/SNI/LB/retry/cache/static/CGI/redirect/WebAuth/file manager/LKCF/hot reload |
| `tests/e2e-auth-advanced.mjs` | 234/0 | NativePasskey real WebAuthn ES256/RS256, ThirdParty OIDC/OAuth/TOTP/2FA, LuckyID bans |
| `tests/e2e-message-event.mjs` | 461/0 | MessageChannels senders + EventCenter intake/dispatch/automation/logs/persistence |
| `tests/ui-e2e.mjs` | 49/0 | Rust/Yew WASM console UI (`/lucky/wasm/`) |
| `tests/ui-docker-e2e.mjs` | 50/0 | live official Docker panel in Chromium: container edit/recreate, logs, processes, volume create/backup, Compose deploy (disposable alpine containers) |
| `scripts/parity-ui-smoke.mjs` | 35/0 | official Vue console route smoke (35 routes incl. `#/docker`) |
| `tests/ui-official-e2e.mjs` | 109/0 | official Vue console full acceptance: 38 route states, 18 UI flows, 53 screenshots (`tests/parity/screenshots/`) |
| `scripts/parity-snapshot.mjs --use-fixtures` | 151/162 matched, 0 rust errors | 162 oracle fixture endpoints across 25 modules (11 diffs: environment netinterface/storage/ingress state, in-memory cron/iconlib logs, random SSL default email, live 25th Docker module in `/api/modules/list`, message-channels queue fields, lightpanel usedBytes) |
| `restored-go/test/e2e_*.mjs` with `RESTORED_GO_BIN=dist/lucky-rs-linux-x86_64-musl.raw` | **0 failed** (all 27 suites) | Rust binary accepts restored-go's own behavioural E2E suites end-to-end |
| `tests/e2e*.mjs` + `e2e_ssl.mjs` (19 Rust suites) | **4718/0** | all Rust backend suites against the final static binary |

```bash
export LUCKY_BIN=/workspace/lucky-rs/target/release/lucky-rs
export DOCKER_HOST=unix:///tmp/no-docker.sock   # skip Docker checks safely when daemon unavailable
node tests/e2e.mjs
node tests/e2e-http3.mjs
node tests/e2e-docker.mjs
node scripts/parity-snapshot.mjs --use-fixtures
node scripts/parity-ui-smoke.mjs
node tests/ui-e2e.mjs
node tests/ui-official-e2e.mjs
```

`scripts/test-e2e.sh` and `scripts/test-e2e-http3.sh` wrap core/HTTP3 runs against any target binary (release, debug, or static musl OpenWRT). The same core and HTTP/3 suites pass against the static musl binary: `target/x86_64-unknown-linux-musl/release/lucky-rs` (and the `dist/` release artifacts).

**Browser UI**: headless Chromium via CDP at `127.0.0.1:9222` (see `scripts/ui-e2e.sh` for the persistent `lucky-browser` fixture). The official Vue 3.10.0 console is the default at `/`/`/lucky/` (and `/lucky/official/`) and is exercised by `scripts/parity-ui-smoke.mjs` (35 routes; verified both at root and `/lucky/official/`) and the deeper `tests/ui-official-e2e.mjs` (109/0: 38 route states, 18 UI flows, 53 screenshots under `tests/parity/screenshots/`). The live official Docker panel is covered separately by `tests/ui-docker-e2e.mjs` (36/0) against real disposable Alpine containers. The pure Rust/Yew console is at `/lucky/wasm/` and is covered by `tests/ui-e2e.mjs` (49 assertions).

**Restored-go behavioral reconstruction**: `restored-go/` builds with Go 1.27.4 (`cd restored-go && go build -o bin/lucky-restored .`) and hosts the full G2–G25 differential tests (`restored-go/test/e2e_*.mjs`, all 0 failed on Go and **all 27 suites 0 failed with `RESTORED_GO_BIN=/workspace/lucky-rs/dist/lucky-rs-linux-x86_64-musl.raw`**) plus `tools/route-audit.mjs` (619/619 official routes classified: 601 implemented, 1 alias, 17 intentionally unsupported).

## Layout

```
src/
  main.rs          admin HTTP/HTTPS listener, safe URL gating, graceful shutdown
  config.rs        lucky.json load/save/watcher, defaults, atomic ConfigManager, base LKCF export
  api/
    mod.rs         full route table, auth middleware, temp tickets, static assets, SPA fallback
    system.rs      login/challenge/2FA/TOTP, baseconfigure, status/WS, history, logs, modules, firewall
    webservice.rs  rules/subrules/groups/settings/auth pages/UA/CGI/statistics/file manager/cache/backend pools
    webservice-ext T3/T15 webservice extras, rule logs, lightpanel/luckypanel routes
    ddns.rs cron.rs ipfilter.rs logscenter.rs messagechannels.rs eventcenter.rs webterminal.rs ...
  proxy/           hyper listeners, TLS/SNI/hot reload, reverse proxy/WebSocket, static/CGI/redirect/WebAuth,
                   L4 TCP/UDP port forward, STUN, response cache, backend pools
    uring.rs       monoio io_uring data plane (eligible HTTP/1.1 rules, SO_REUSEPORT, openat2/sendfile)
    http3.rs       QUIC/HTTP-3 listener (quinn + h3, 0-RTT/425, Retry, CC/GSO/PMTUD/qlog)
  state.rs         Arc<AppState> wiring + hot-reload watchers for all module runtimes
  auth.rs ssl.rs ftp.rs webdav.rs storage.rs logscenter*.rs webterminal/terminal.rs ipdb.rs ipfilter.rs
  ingressprotection.rs securitygroups.rs messagechannels.rs eventcenter*.rs ddns.rs cron.rs
  nativepasskey.rs webauthn.rs totp.rs bcrypt.rs thirdparty.rs luckyid.rs ...
restored-go/       behavioral Go reconstruction (G1–G25, 25 modules incl. Docker) + differential e2e suites + route audit
wasm-ui/           Rust/Yew WASM console (8 pages)
web/               WASM shell + official v3.10.0 Vue SPA at official.html (/lucky/official/)
web/static/        prebuilt WASM assets and official Vue assets
tests/             e2e*.mjs suites, parity fixtures/reports, UI acceptance, bench.mjs
examples/          h3_client.rs, h3_bench.rs
scripts/           build-env/build/build-openwrt/build-cross/test-e2e*/parity-snapshot/parity-ui-smoke/ui-e2e/openwrt helpers
vendor/dns-update  vendored dns-update 0.6.6 patched for static musl/OpenWRT
```
