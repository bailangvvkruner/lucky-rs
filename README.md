# lucky-rs

A Rust rewrite of the Lucky 3.10.0 reverse proxy / DDNS / network toolbox. The web console is a pure-Rust **Yew / WebAssembly** SPA in `wasm-ui/` (compiled into `web/static/wasm/` and served from `web/`), talking to an Axum + Tokio + Hyper control plane and an io_uring / Quinn data plane. Designed for static builds on OpenWrt and for low-latency, real-time hot reload.

## Highlights

- **High performance**: hybrid data plane — eligible plain HTTP/1.1 rules run on a **Linux io_uring (monoio) thread-per-core, SO_REUSEPORT** engine with a lean HTTP/1.1 codec (inline header spans, no per-request `HeaderMap`), precompiled upstream metadata, reusable per-connection request/response buffers, `openat2(RESOLVE_BENEATH)` file resolution, and zero-copy `sendfile(2)` for file bodies ≥4 KiB; TLS/H2/H3, HTTPS upstreams and other web-service types run on the Tokio + Hyper + Quinn stack. Both paths use lock-free `ArcSwap` config snapshots and precompiled rule/subrule hot-path data (`TCP_NODELAY`, keep-alive, streaming bidirectional bodies, WebSocket/Upgrade tunneling).
- **HTTP/3**: set `EnableTLS: true` + `Http3: true` on any web service rule; TLS 1.3-only QUIC endpoint (ALPN `h3`) shares the same proxy/file/text/auth/IP-filter handler as HTTP/1.1/2 on the same port. Advanced transport features: 0-RTT early data (non-idempotent requests arriving in 0-RTT are rejected with HTTP `425 Too Early`), Retry address validation with configurable token lifetime, BBR/CUBIC/NewReno congestion control, UDP GSO/GRO and PMTU discovery, ACK-frequency extension, keep-alive/idle timers, large flow-control windows, HTTP/3 greasing, extended CONNECT and DATAGRAM negotiation, and optional qlog capture. Enabling/disabling `Http3` or changing TLS settings hot-reloads without restarting the TCP listener; removing the rule closes its QUIC endpoint.
- **io_uring hot reload**: the io_uring engine is selected per rule automatically (`monoio::utils::detect_uring()`); `LUCKY_IO_URING=0` disables it and forces Tokio/epoll. Reloading a rule swaps its `ArcSwap` handle in place without rebinding; deleting/disabling a rule stops its worker threads, drains in-flight accept cancellations and closes the listening fds before returning from reload.
- **Real-time hot reload**: every admin mutation persists `lucky.json` atomically and broadcasts a new `RootConfig` version. A file watcher notices external edits to `lucky.json` (debounced 150 ms, serialized with writes) and reloads without restart.
- **Web reverse proxy** (`webservice`): reverse proxy (HTTP/HTTPS, WebSocket upgrade, HTTP/2 upstreams, streaming, automatic proxy headers, custom request headers, WOL), file server with directory listing/range/ETag/mounts, text output with variables, redirect, subrules + groups, Basic Auth, WebAuth cookie sessions, IP/UA filters, **backend pools** (weighted round-robin/least-connections/random, HMAC-signed sticky sessions, retries, passive + active health checks, live status/errors), **client identity engine** (global/custom/direct modes, trusted proxy CIDR + header chains, rule matching + preview API with optimistic-concurrency revision), per-rule/subrule rate/concurrency/404 limits, dynamic target-port proxy, request/response logs, Nginx-style configuration compiler, and structured hot-reloadable configuration (full original rule/subrule option surface including auth, TLS/HTTP3, timeout, ECH and ProxyProtocol fields). The original Lucky option surface is exposed by the WASM editor (basic / performance & limits / global auth / display / JSON tabs for rules; route / reverse proxy / Nginx / client IP / access control / auth / security / WebAuth / performance / logs / timeouts / backend pool / JSON tabs for subrules) and the API accepts the original frontend payload helpers (`BackendPoolEdits` / `BackendPoolConfig` / `custom-configuration/check` / `edit-snapshot`).
- **Rust WASM console (Yew)**: `wasm-ui/` replaces the Vue frontend with a Rust/Yew single-page app compiled to `wasm32-unknown-unknown`. It uses a desktop-style app shell: a fixed grouped left navigation sidebar, a scrollable center workbench with per-page search and status/list filters, and a right-side slide-in drawer for every create/edit form, global settings and log viewer (Escape or backdrop closes it). It logs in through the RSA-2048 challenge flow entirely in Rust/WASM and implements eight working pages: Overview, DDNS, Web Service (rules + subrules + groups), STUN, SSL/TLS, Cron, Web Terminal (WebSocket PTY + `vt100` terminal emulator with paste support), and Docker (containers, logs, images pull/remove, networks/volumes create/delete, summary). Auth expiry clears the token and returns to the login screen. The service worker is unregistered so the WASM shell always boots fresh. The complete official Lucky v3.10.0 Vue SPA extracted from the official 3.10.0 binary (232 JS chunks, 133 CSS files, locale + WOFF2) is also shipped under `web/static/` and served as an opt-in compatibility console at `/lucky/official/` (login + module APIs work against the Rust backend); `web/index.html` at `/lucky/` still boots the Rust/Yew WASM console.
- **Network modules**: DDNS (URL/interface/script IP sources; the full 26-provider Lucky catalog — cloud DNS providers through the vendored `dns-update` crate, built-in Cloudflare / DuckDNS / FreeMyIP / Dynv6 / callback webhook updates, and direct handlers for Alibaba Cloud ESA, Tencent EdgeOne, DNSLA, DNSPod.CN / DNSPod.COM, Dynadot, DNSHE, JD Cloud DNS and West.cn — manual sync, hot-reloaded tasks and global configure), TCP/UDP port forward, STUN (real UDP relay, RFC 5389 Binding responses for clients and server-mapped public address probing, 30 s refresh, hot reload on listen/target/server changes, `/stun/results` + `/stun/logs`), cron jobs (local command + webhook execution, manual trigger, logs), IP filter rules, TLS certificate store with SNI/dynamic self-signed certs and real-time hot reload, SSL management with Rust `rcgen` self-signed generation (`POST /lucky/api/ssl/generate`), WOL magic packets, Security Groups, message channels, terminal (local PTY over WebSocket, hot-reloadable connections), storage, icon library, IPDB query surface, ingress protection surface, LuckyID and logs center/event center compatibility surfaces.
- **Docker management (real Engine API)**: transparent thin HTTP proxy over the Docker Unix socket (`/var/run/docker.sock`, configurable via `/lucky/api/docker/config`): container list/inspect/start/stop/restart/remove/logs, image list/pull/remove, network list/inspect/create/delete, volume list/inspect/create/delete, summary, disk usage, compose action surface. Only the daemon socket is required; no extra Docker daemon or `bollard` dependency.
- **Compatibility**: API is exposed at `/lucky/api` and `/api`; original Lucky API shapes are preserved so both the WASM console and external scripts work. Login supports RSA-2048 challenge/response (with chunked PKCS#1 v1.5 for large payloads), `openToken` header/query, admin tokens, temp access tickets, token revocation on logout. Unauthenticated API calls return HTTP 200 `{"ret":-1,"msg":"login invalid"}`; wrong `openToken` returns HTTP 403 `{"msg":"OpenToken error","ret":-1}`. Unknown API paths return HTTP 404 `"Are you ok？"` instead of SPA HTML.
- **Admin helpers**: file manager for file server rules, local path browser (list/read/stat/mkdir/rename/delete), config export ZIP, logs, status + WebSocket gzip stream, host process/connection inspection.

## Build

All compilation is intended to run in separate Docker containers; the repository itself only keeps sources, fixtures and extracted release binaries under `dist/`.

### Docker (primary, no local Rust toolchain)

```bash
./scripts/docker-build.sh          # builds static musl image + exports dist/lucky-rs-linux-x86_64-musl (UPX-packed when upx is available)
./scripts/docker-e2e.sh            # builds e2e image and runs core + HTTP/3 suites inside Docker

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

`docker-build.sh` / `docker-e2e.sh` talk to the mounted Docker daemon (`DOCKER_HOST=unix:///var/run/docker.sock` by default). Build layers and Cargo caches live in the Docker daemon, not in `target/`.

### Release profile and binary size

The release profile uses `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"` and `strip = true` to keep full data-plane throughput. The uncompressed static musl ELF is ~20.7 MB (`dist/lucky-rs-linux-x86_64-musl.raw`). When `upx` is on `PATH` (or `UPX_BIN` points to it), `scripts/docker-build.sh` also writes the deployable `dist/lucky-rs-linux-x86_64-musl` with `upx --best --lzma`, reducing it to ~6.1 MB (~71% smaller). The raw binary is preserved alongside it for benchmarking or maximum startup speed; set `LUCKY_UPX=0` to skip packing. UPX decompresses at process start (~0.6–0.7 s on this x86_64 host, versus ~0.3 s for the raw ELF); after startup there is no steady-state throughput penalty. An `opt-level = "s"` trial shrank the raw ELF to ~14.9 MB but lost ~19% on the HTTP/1.1 text fast-path benchmark (84k → 67k req/s), so it was not kept.

### Runtime distro compatibility

`dist/lucky-rs-linux-x86_64-musl` is a fully static musl executable (no PT_INTERP, no glibc dependency), so the same binary runs on both glibc and musl userlands. Tested via Docker against each distro with the default seccomp profile (HTTP admin/UI/API, `openToken` status + an HTTP/3 TLS rule request):

- `alpine:3.20` (musl)
- `ubuntu:20.04`, `ubuntu:22.04`, `ubuntu:24.04` (glibc)
- `debian:12-slim`, `debian:13-slim` (glibc)

All six passed. A dynamically linked glibc build is not shipped because it would not run on Alpine; only the static musl artifact is distributed. The binary is currently built for `x86_64` Linux; ARM/MIPS routers need a target rebuild. The data plane auto-detects io_uring: when `io_uring_setup` is available it uses monoio, and in containers whose seccomp blocks io_uring (including the default Docker profile) it transparently falls back to Tokio/epoll. HTTP/3 needs UDP access to the listen port. To exercise io_uring inside Docker, start the container with `--security-opt seccomp=unconfined`; the host kernel must have io_uring enabled (`kernel.io_uring_disabled=0`).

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

Set `LUCKY_WEB_DIR=/etc/lucky-web` and `LUCKY_DATA_DIR=/etc/lucky` if your firmware layout differs, or pass `-cd /etc/lucky`. Add a firewall redirect for port 16601 if WAN/LAN access to the admin UI is desired.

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

End-to-end suites (Node built-ins only, no npm dependencies). They spawn a temporary server with a fresh data dir, real HTTP/WebSocket/UDP/TLS fixtures and validate **311 core assertions** across all modules, hot reload, listener close on disable/delete, persistence, auth, the Rust WASM shell/assets, SSL `rcgen` generation, STUN rebinding/aliases, DDNS provider updates for all 26 Lucky providers against local mock endpoints and (when a Docker socket is reachable) real Docker network/volume create/delete. The same suite passes against both the native release binary and the static musl OpenWrt binary:

```bash
./scripts/test-e2e.sh                           # target/release/lucky-rs
./scripts/test-e2e.sh target/debug/lucky-rs
./scripts/test-e2e.sh target/x86_64-unknown-linux-musl/release/lucky-rs
LUCKY_BIN=target/debug/lucky-rs node tests/e2e.mjs
```

HTTP/3 end-to-end suite (30 assertions): builds the `h3_client` example if needed, then verifies HTTP/3 text/proxy/file/HEAD/range/basic-auth, HTTP/1.1 TLS fallback on the same port, hot enable/disable of `Http3` without restart, QUIC endpoint shutdown on rule delete, the advertised advanced transport feature log line, qlog file capture, and restarting with congestion-control/retry/GSO/datagram env overrides:

```bash
./scripts/docker-e2e.sh                                       # both suites inside Docker
H3_CLIENT=dist/h3_client ./scripts/test-e2e-http3.sh dist/lucky-rs-linux-x86_64-musl
```

After a Docker build, `dist/` contains the extracted static musl binary (`lucky-rs-linux-x86_64-musl`, UPX-packed when `upx` is available; uncompressed original at `lucky-rs-linux-x86_64-musl.raw`) and e2e client (`h3_client`); local `target/` build directories and the local Cargo registry cache are removed.

Browser UI end-to-end suite (49 assertions) runs through the Chrome DevTools Protocol against a **persistent host-network headless Chromium** (container `lucky-browser`, image `lucky-browser:local`, `--restart unless-stopped`, CDP debug endpoint `http://127.0.0.1:9222/json`; Chromium `--headless=new --no-sandbox --remote-debugging-port=9222 --remote-allow-origins=*`, with `fonts-wqy-zenhei` for CJK rendering):

```bash
# uses/restarts lucky-browser and runs tests/ui-e2e.mjs (default target preview :16602)
./scripts/ui-e2e.sh
# override target/credentials/screenshots
LUCKY_UI_URL=http://127.0.0.1:16602/lucky/ LUCKY_UI_ACCOUNT=lucky LUCKY_UI_PASSWORD=lucky-rs-2026 \
  UI_SHOTS=/tmp/ui-shots ./scripts/ui-e2e.sh
```

The suite validates the app-shell geometry (fixed 240px full-height left sidebar, independent scrollable main pane, sticky topbar, 3 grouped nav sections), all eight routes render with center search/status filter bars, the DDNS drawer provider catalog (26 providers) and credential field switching, the right-side drawer for create/edit (560px normal / 780px wide, full-height, right-edge alignment, Escape/backdrop/close-button dismissal, center stays mounted), Docker list search/clear/status-pill filtering and empty state, and zero browser console/runtime errors. Earlier interactive checks also covered DDNS task CRUD + sync + webhook, Web Service rule/subrule CRUD + listener hot start/stop, STUN rule CRUD + Binding reply + UDP relay + hot port swap, SSL self-signed generate/save/toggle/delete, Cron local command + webhook + manual trigger, Web Terminal PTY session + keyboard input, Docker logs/start/stop/create/delete/pull, settings persistence, and auth-expiry return to login.

The browser fixture is persistent and reusable for UI automation/debugging: `docker ps` shows `lucky-browser` running with host networking and CDP on port 9222. Rebuild the image once from `debian:12-slim` if needed with `apt-get install -y --no-install-recommends xdg-desktop-portal-gtk fonts-wqy-zenhei chromium`, then commit with the Chromium CMD.

Benchmark (keep-alive HTTP):

```bash
node tests/bench.mjs http://127.0.0.1:16601/lucky/manifest.webmanifest 64 5
```

Measured in this container against the native release build (Node client, 64 keep-alive connections, 5 s): ~6.8k req/s cached manifest and ~5.0k req/s on `/api/status`, with p50 ~7.9 ms / ~12.0 ms respectively. Release startup (including RSA-2048 auth key generation) is ~0.45 s.

### Comparison vs ruxen (0.2.3 source build, same 2-core host)

HTTP/1.1, 64 keep-alive connections, 2 s x 4 ABBA pairs, custom C poll-based client (`/workspace/bench-fixtures/bench_http.c`), 0 errors. The main development container has Docker seccomp blocking `io_uring_setup` (`Seccomp: 2`), so the io_uring comparison below was run inside a sibling container started with `--security-opt seccomp=unconfined --network host` on the same 2-core host, with ruxen started as `RUXEN_DRIVER=io_uring` and lucky-rs on its monoio io_uring data plane (2 workers, `transport=io_uring` confirmed in logs):

| Scenario | lucky-rs io_uring | ruxen io_uring | ruxen / lucky-rs |
| --- | ---: | ---: | ---: |
| text output (`/`) | 124,187 req/s | 109,812 req/s | 0.884x |
| static 8 KiB file | 47,843 req/s | 45,467 req/s | 0.950x |
| reverse proxy -> local backend | 43,990 req/s | 37,369 req/s | 0.849x |

After the lean fast-path pass (final musl release build, measured with the same ABBA harness), lucky-rs io_uring is faster than ruxen io_uring on all three workloads: 1.13x on text output, 1.05x on the 8 KiB static file, and 1.18x on reverse proxy (a ruxen/lucky ratio below 1.0x means lucky-rs is faster). This pass replaced per-request `HeaderMap`/String construction with borrowed byte spans over an inline request head, precompiled upstream targets/host/keep-alive options, reused per-connection request/response buffers, built proxy requests and responses directly into those buffers, and added openat2 + sendfile static serving.

For reference, before the lean fast-path pass the same-day Tokio/epoll path in lucky-rs vs ruxen io_uring measured 84,257 vs 116,525 req/s text (1.383x), 33,513 vs 47,158 static (1.407x), and 21,083 vs 38,936 proxy (1.847x); the earlier monoio baseline was 109,905 vs 113,246 text, 37,637 vs 45,529 static, and 26,878 vs 38,479 proxy. Earlier epoll-vs-epoll ABBA results were 81,988 vs 91,487 text, 37,716 vs 47,250 static, 23,556 vs 32,289 proxy.

HTTP/3 (QUIC, 16 connections, 2 s, `examples/h3_bench`, 0 errors): lucky-rs text 30,191 req/s, 8 KiB file 13,055 req/s, reverse proxy 11,477 req/s. ruxen 0.2.3 source build advertises `--with-http_v3_module` and answers single HTTP/3 requests, but resets the QUIC connection after a few requests on the same connection (repeat-request h3 benchmark receives `reset by peer`); reconnecting per request yields only 20-75 req/s with ~35% errors.

## Layout

```
src/
  main.rs          admin listener (HTTP/HTTPS), URI trailing-slash normalization, graceful shutdown
  config.rs        lucky.json load/save/watcher, defaults, atomic ConfigManager
  api/
    mod.rs         full route table, auth middleware, static assets, SPA fallback, CORS
    system.rs      auth/login, baseconfigure, status/WS, history, logs, modules, update stubs
    webservice.rs  rules/subrules/groups/settings/auth pages/UA/cgi/statistics/file manager
    modules.rs     ddns, ssl, cron, ipfilter, portforward, stun, security groups, thirdparty,
                   message channels, eventcenter, storage/local-path, terminal, webdav/ftp,
                   wol, iconlib, ipdb, ingress, nativepasskey, luckyid, logscenter, docker
  proxy/           hyper listeners, TLS cert store, reverse proxy/WS, file server, L4 TCP/UDP, STUN
    uring.rs       monoio io_uring data plane (eligibility, SO_REUSEPORT workers, HTTP/1.1 codec,
                   text/file/redirect/reverse-proxy fast paths, upstream keep-alive pool, WS tunnel)
    http3.rs       QUIC/HTTP-3 listener (quinn + h3, 0-RTT/425, Retry, CC/GSO/PMTUD/ACK-freq, qlog)
  auth.rs cron.rs ddns.rs terminal.rs logs.rs metrics.rs status.rs state.rs util.rs
wasm-ui/           Rust/Yew WASM console (Cargo.toml, Cargo.lock, index.html, style.css, src/pages/*)
web/               WASM shell (index.html) + /static/wasm build output + official v3.10.0 Vue SPA at `official.html` (`/lucky/official/`)
tests/e2e.mjs      end-to-end integration suite (311 assertions; Docker checks when socket available)
tests/e2e-http3.mjs HTTP/3 end-to-end suite (30 assertions)
tests/ui-e2e.mjs   headless Chromium CDP app-shell/UI suite (49 assertions)
vendor/dns-update  vendored dns-update 0.6.6 (patched to rustls-no-provider for static musl/OpenWRT; see PATCHES.md)
tests/bench.mjs    HTTP throughput/latency benchmark
examples/h3_client.rs  minimal HTTP/3 client used by e2e
examples/h3_bench.rs   HTTP/3 load generator (keep-alive or reconnect-per-request)
scripts/           build-env.sh, build.sh, build-openwrt.sh, test-e2e*.sh, ui-e2e.sh, docker/OpenWrt helpers
```
