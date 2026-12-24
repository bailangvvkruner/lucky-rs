# Lucky 3.10.0 Rust parity task plan

Goal: make `lucky-rs` a real, working implementation of **all** modules shipped
by the official Lucky 3.10.0 build (not just API-shaped stubs), with each module
implemented one at a time and accepted by its own E2E suite.

> **Clarification (2026-12-20):** the downloaded official binary is only an
> oracle/reference. It is **not** the restored Go deliverable. The Go source
> restoration task board (built by us from recovered symbols/behaviour) is in
> `GO_RESTORE_PLAN.md`; Rust tasks below are accepted per module after/alongside
> the restored Go module is verified.

Oracle: official `lucky_3.10.0_Linux_x86_64.tar.gz` (commit
`915b2dbc5ee1d2604ae81ca4083fa93f6f751df1`, Go 1.27.4, built 2026-12-07),
unpacked and running locally on HTTP `:16651` / HTTPS `:16652`.
Reference frontend: 372 assets recovered from that binary and served by
`lucky-rs` at `/lucky/official/` (`web/official.html`).

## Definition of done for every task

A task is only checked off when all of the following are true:

1. **Real implementation** — the daemon/engine/feature actually runs (no
   `generic_ok` / no-op handlers on the module's primary operations).
2. **Official API compatibility** — route paths, JSON keys, `ret`/error
   semantics and persisted shape match the official oracle. Capture the
   official response first; never guess field names.
3. **Persistence & hot reload** — save survives restart and changes apply
   without restarting the process where the official binary does so.
4. **Dedicated E2E** — a `tests/e2e-<task>.mjs` (or a numbered block in
   `tests/e2e.mjs`) covers normal paths, validation failures, restart
   persistence and live behaviour. It must run against the release binary and
   print `0 failed`.
5. **UI smoke** — the corresponding page/module at `/lucky/official/` loads
   against the Rust backend in headless Chromium with no 4xx/5xx API errors or
   JS exceptions. Rust WASM pages are added/extended when applicable.
6. **Regression** — existing suites still pass (`e2e.mjs`,
   `e2e-http3.mjs`, `ui-e2e.mjs`).

## Oracle & acceptance commands

```bash
# Start/restart the official Go oracle (local test credentials 666 / 666)
cd /workspace/lucky-official && \
  setsid nohup ./lucky -port 16651 -cd /workspace/lucky-official/data \
  </dev/null >official.log 2>&1 & echo $! > pid

# Verify the oracle is healthy (currently 15 checks)
cd /workspace/lucky-rs && node scripts/check-official-oracle.mjs

# Rust release test commands
LUCKY_BIN=dist/lucky-rs-linux-x86_64-musl.raw E2E_PORT=18661 LUCKY_IO_URING=0 node tests/e2e.mjs
LUCKY_BIN=dist/lucky-rs-linux-x86_64-musl.raw H3_CLIENT=dist/h3_client node tests/e2e-http3.mjs
UI_SHOTS=/tmp/ui-shots ./scripts/ui-e2e.sh
```

## Task board (execute in order; one task = one implementation + one E2E acceptance)

### T0. Oracle, inventory and parity harness
- [x] **T0.1 Official oracle verified (reference only)** — downloaded binary
      unpacked, 25 modules start, frontend/static/HTTPS/login/module endpoints
      check out (`15 passed, 0 failed`, see
      `scripts/check-official-oracle.mjs`). This is not the restored Go build;
      see `GO_RESTORE_PLAN.md` for the Go source-reconstruction gate.
- [x] **T0.2 Route inventory diff committed** — reproducible extraction in
      `scripts/extract-official-routes.mjs`: official Go binary Gin route
      registrations (`go tool objdump` on `...RegisterAPI` + helper functions,
      781 call sites) and official frontend `web/static/js/*.js` references vs
      `src/api/mod.rs`; committed `tests/parity/route_inventory.json` and
      `tests/parity/ROUTE_INVENTORY.md`. Result: 619 official backend routes,
      531 frontend refs (174 frontend-only/optional e.g. Docker), 517 Rust
      routes, 461 matched, 35 wildcard fallback covered, **158 missing backend
      routes** grouped by module (reverseproxy 38, messagechannels 35,
      webterminal 20, ipfilter 11, luckyid 10, ...).
- [x] **T0.3 Parity snapshot runner** — `scripts/parity-snapshot.mjs` +
      `tests/parity/endpoints.json`: spawns a dedicated official oracle copy
      (unique ports/config, never mutating the shared 16651 oracle) and a
      fresh lucky-rs, logs in with RSA challenge auth, captures GET snapshots
      for 156 endpoints across 25 modules, normalizes volatile fields
      (tokens/timestamps/runtime gauges/ports/paths), saves per-module
      fixtures under `tests/parity/fixtures/`, and writes
      `tests/parity/PARITY_REPORT.md` + `tests/parity/parity_report.json`.
      Updated after T1: **162 endpoints, 37 matched, 125 diffs,
      0 official errors, 8 rust errors** (core 21/21; original baseline was
      17/156 matches, 139 diffs) (details per module in the report). `--use-fixtures`
      re-runs Rust-only diff against committed official fixtures.
- [x] **T0.4 Oracle frontend smoke harness** —
      `scripts/parity-ui-smoke.mjs` (CDP via existing headless Chromium :9222)
      spawns a fresh lucky-rs, logs into the recovered official Vue console at
      `/lucky/official/` with RSA-challenge auth, and visits all 30 official
      frontend module pages + about/status/log/settings/directory. For each
      page it asserts the hash did not redirect away, non-empty rendered app
      content, no uncaught JS exceptions/console errors, and no same-origin API
      responses with HTTP >= 400. Baseline: **34 passed, 0 failed**; report
      committed at `tests/parity/UI_SMOKE.md` +
      `tests/parity/ui_smoke_report.json`. (The original 3.10.0 frontend router had no Docker
      route; the live official frontend synced in T18 adds `#/docker` /
      DockerManagement, so the current smoke run covers 35 routes including it.
      /messagecenter is a query target and /systemfirewall redirects to /set.)
- Acceptance: `node scripts/check-official-oracle.mjs` + parity runner baseline
  report committed; current Rust deviations listed per module.

### T1. Core system, auth, config and status
- [x] Login challenge/session contract matches official: 400 + msg without a
      64-hex `Lucky-Login-Session`, binding/session challenge shape
      (`binding`/`challengeId` 24/`nonce` 24/`expiresIn` 120/`publicKey`),
      RSA-PKCS1 challenge-only login, wrong-password `ret:2 need2FA:false`,
      success `msg:"管理员后台登录成功。"` + `safeURL` + frontendsetting subset,
      HS256 JWT 303-char token, logout revocation. Covered by
      `tests/e2e.mjs` (challenge/login contract block).
- [x] `/api/modules/list` (25 modules official order/names/verify flags incl. Docker,
      extraModules, hiddenModules, modulesVerifyStatus), `/api/baseconfigure`
      (official defaults, LoginAppearance, ClientIdentity, IngressProtection,
      netinterfaces, resourceCapacity, snapshotRevision), `/api/info`,
      `/api/status/*` (status warmup/live, module-overview, host-overview,
      host-processes paging/summary, host-connections paging/summary, storage
      capacity warmup/live, history meta/invalid-range/samples). Core parity
      snapshot: **21/21 matched, 0 diffs**.
- [x] `/frontendcontroll` (effective accent default), `/LoginPageConfig`,
      loginappearance preview, background assets upload/list/get/delete,
      frontend preferences + directory pins GET/PATCH, `/api/configure`
      export ZIP (`lucky_base.lkcf` entry) + import confirmation key +
      `/api/restoreconfigureconfirm` single-use confirm. (Rust export uses its
      JSON config inside the LKCF-named entry; binary LKCF v2 codec deferred.)
- [x] WebSocket `/api/status/ws` gzip binary payload verified.
- Acceptance: `tests/e2e.mjs` core blocks (**345 passed / 0 failed**) + parity
  core snapshot **21/21**; official UI `/lucky/official/` login + all 34
  routes smoke clean (`tests/parity/UI_SMOKE.md`, 34/0).

### T2. SSL certificates and ACME
- [x] SSL store CRUD, upload/paste/path/fnos/platform sources, mapping-path
      writes, computed `CertsInfo` (Domains/SAN/MD5/SHA1/SHA256/Serial/UTC
      validity), enable/toggle, ordering, download ZIP, flush/path refresh,
      logs/lastlogs, manual sync restriction, syncclients, settings/revision,
      IP-source preview/capabilities, client-auth directory/record/change,
      platform deployment config/status/capabilities.
- [x] Real ACME client (built-in HTTP-01; TLS-ALPN-01/DNS-01 configuration
      accepted but not implemented as separate challenge solvers) with
      RFC 8555 directory/nonce/account/newOrder/authz/challenge/finalize/cert
      flow, JWS ES256 + JWK thumbprint, persistent account storage
      (`acme_accounts.json`), HTTP-01 challenge wiring to the web/admin
      listeners, RSA-2048/4096 and ECDSA P-256/P-384 CSR generation, issue,
      flush renewal, background renewal scheduler, cancellation, per-cert
      ACME logs, and local filesystem platform deployment adapter.
- [x] Official `/api/ssl/*` shapes: parity snapshot **7/7 matched, 0 diff**
      (committed `tests/parity/fixtures/ssl.json`; ssl-only report run kept
      out of tracked report files). `/api/acme/*` verified against official:
      no separate runtime routes (404), with ACME driven through
      `/api/ssl/*` and `/.well-known/acme-challenge/*`.
- [x] LKCF v2 AES-256-GCM/CRC16/CRC32 persistence for `lucky_ssl.lkcf`
      (zstd read via system libzstd, uncompressed on write), restart reload,
      and live TLS resolver refresh on cert CRUD/settings/ACME completion.
- Acceptance: `tests/e2e_ssl.mjs` (**161 passed / 0 failed**) — local mock ACME
CA verifying JWS signatures, issuing SAN certificates from OpenSSL-verified
CSRs over real HTTP-01, RSA + EC issuance, flush renewal, account reuse,
cancel, validation failures, mapping/path flush, ZIP download, TLS/SNI,
default-cert precedence, hot reload, restart persistence/LKCF, RSA challenge
login with `Lucky-Login-Session`, client-auth/platform/IP-source shapes.
Companion checks: `tests/parity/UI_SMOKE.md` **34/0**; core
`tests/e2e.mjs` **338 passed / 3 failed** in this container only because the
shared `/var/run/docker.sock` mount is stale (`Connection refused` on the
three Docker control-plane checks; the non-Docker baseline is unaffected —
**345/0** when a Docker daemon is reachable). `cargo test` **9/0** (fixed a
pre-existing sticky-cookie unit-test header setup bug) and `cargo check`
clean.

### T3. Web service (reverse proxy / file server / redirect / text / SNI / WebAuth)
- [x] Real reverse-proxy data plane: HTTP/HTTPS forwarding, Host/target rewrite,
      `X-Forwarded-*`/custom/delete backend headers, CORS, WebSocket tunneling,
      backend pools (weighted round robin/IP hash/least requests/failover) with
      signed sticky cookie, passive health, retries/timeouts and status snapshot,
      backend error history, response cache (`ResponseCache` config plus real
      `cache/status` and `cache/prune` routes), path prefix strip/join, TLS
      termination via uploaded cert store, TLS ClientHello SNI passthrough for
      `SNIRouting`, access logging/statistics. Implemented in
      `src/proxy/{mod,handler,pool}.rs`; LKCF v2 persistence in `src/config.rs`.
- [x] File server / handler parity: multi-mount/static root resolution, index
      names, directory listing/security headers, hidden/forbidden/traversal
      rejection, MIME types, ETag/304, ranges/HEAD, gzip text assets, FastCGI
      execution with official CGI env/response parsing, redirect/text handlers
      with variables and custom status/type, WebAuth browser/non-browser flow
      (challenge/RSA login/cookie rotation/cookie strip/admin sessions/TTL/clear),
      and local file-manager operations (meta/list/stat/read/save/chunk/upload/
      mkdir/move/copy/trash/restore/archive zip preview+commit/discard/legacy
      download).
- [x] Webservice admin API parity for all 112 official `/api/webservice/*`
      routes plus 4 dedicated Rust extras (cache status/prune, rule/subrule
      lookup, clear-subrule sessions): rules/subrules/groups/order, validation,
      auth-pages/error-responses, CGI CRUD, UA filter, WebAuth sessions,
      frontend state, logs/lastlogs/subrule logs, statistics/storage/export/
      import/thresholds, backend pool & dynamic target port status, backend
      errors, edit-snapshot/sub-config optimistic versions, discovery,
      message-callback-channels, lightpanel/luckypanel hooks. G25 conservative
      non-goals kept explicit: 17 intentionally unsupported routes return
      official JSON/plain-404 responses; T15 removed routes return plain 404
      `Are you ok？`; route audit 619/619 handled (0 missing webservice routes).
- [ ] Residual T3 plan gaps (not faked): `ProxyProtocolV2` inbound/outbound
      framing, ECH/ECHConfig active advertisement, gRPC/h2c-specific end-to-end
      coverage, HTTP/2 and HTTP/3 e2e assertions, and AutoProxyLocation parity
      specifically on the io_uring fast path.
- Acceptance: `tests/e2e-webservice.mjs` **359 passed / 0 failed** covering
  route inventory/G25 acknowledgement, config/rule/group CRUD/order/validation,
  reverse proxy HTTP/WebSocket/TLS/SNI/rewrite/headers, load balancing/sticky/
  health/retry, response cache, redirect/text, FastCGI CGI, file server/range/
  gzip/auth, file manager CRUD/upload/archive, WebAuth login/session flows,
  admin logs/lastlogs/subrules/backend pool, hot reload and LKCF restart
  persistence. Core `tests/e2e.mjs` **338 passed / 0 failed** (no-Docker
  socket); `parity-snapshot --use-fixtures --only reverseproxy` **13/13**;
  official UI smoke **34/0** including `#/web` (webservice).

### T4. DDNS
- [x] Provider/record/IP-source parity: Aliyun, DNSPod/TencentCloud, Cloudflare,
      Huawei, GoDaddy, Namecheap, DuckDNS, No-IP, DNS.COM, 3322, DynV6,
      FreeMyIP, Aliyun ESA, EdgeOne, DNSHE, DNSLA, Dynadot, JDCloud and West
      direct request shapes, plus vendored `dns-update` adapters (Huawei,
      NameSilo, Porkbun, Spaceship, Name.com, Vercel, DeSEC, Baidu, Volcengine,
      DigitalOcean, Linode, Gandi, ClouDNS, ...). Record types A/AAAA/CNAME/
      ALIESAIPS/TXT/SPF/MX/SRV/CAA/NS/HTTPS/SVCB; URL/interface/command/
      odhcpd-file/router IPv4+IPv6 resolution; callback custom headers and
      success-content checks; task/global webhook test and retries; router
      providers/test/SSH host key; task/record order; enable/expanded/config/
      credential-sources/ip-source-defaults; odhcpd clients; manualSync; logs
      pagination; real interval scheduler; external LKCF hot reload; restart
      persistence. Implemented in `src/ddns.rs` + `src/api/ddns.rs`.
- [x] Official `/api/ddns/*` shapes wired, including `/api/ddns/task`
      (GET 404), `/api/ddnstasklist`, `/api/ddns` CRUD, `/api/ddns/task/{key}`,
      `/api/ddns/configure`, `/enable`, `/expanded`, `/ipsectionexpanded`,
      `/logs`, `/lastlogs`, `/credential-sources`, `/odhcpdclients`,
      `/manualSync/{key}`, `/taskorderadjustment`,
      `/recordOrderadjustment/{key}`, `/webhooktest`, `/getipfromcmdtest`,
      `/ip-source-defaults`, `/ip-source-test`, `/ipv6-selection-test`,
      `/router-*`, record option/delete routes, plus legacy `/api/ddns/task`+
      `/manualSync` compatibility for existing e2e clients.
- [x] Acceptance: `tests/e2e-ddns.mjs` — 414 passed, 0 failed (local mocks for
      callback + 11 provider families, real scheduler IP-change cycle, router
      adapters, webhooks, IPv6 URL/odhcpd, logs pagination, external LKCF hot
      reload, restart persistence). `parity-snapshot --use-fixtures --only
      ddns`: 11/11 matched, 0 diff. Core `tests/e2e.mjs`: 338 passed, 0 failed.
      Official UI smoke: 34 passed, 0 failed including `#/ddns`.

### T5. Port forward, STUN and WOL
- [x] PortForward: real TCP/UDP forwarding, rule configure/enable/order,
      hot reload, connection accounting, access/blocked logs, stats and runtime
      state. Implemented in `src/proxy/portforward.rs`; lkcf persistence,
      legacy flat rule compatibility, exact official validation/error strings.
- [x] STUN full parity: embedded STUN UDP binding responder + public-address
      discovery client (UDP/TCP XOR-MAPPED-ADDRESS), TCP/UDP forwarding, all
      `/api/stun*`/`/api/stunrule*` shapes, configure/enable/order, results,
      logs, webhook test, hot reload. Implemented in `src/proxy/stun.rs`.
- [x] WOL: magic packets with repeat/ports/broadcast lists, devices/groups/
      layout/service configure/interface list, SSH connection/test + shutdown/
      wakeup, webhook test, logs. Implemented in `src/wol.rs`; LKCF
      persistence and official computed/redacted shapes.
- Acceptance: `tests/e2e-l4-wol.mjs` — 199 checks: real TCP/UDP echo through
  port forward, fake STUN server/binding + discovery, webhook, magic packet
  capture, SSH validation, restart persistence, hot reload; parity fixtures
  10/10 for portforward/stun/wol; main E2E 338/338; UI smoke 34/34 including
  `#/portforward`, `#/stun`, `#/wol`.

### T6. Cron
- [x] Full cron schema: groups/collapsed/collapsed states/taskcount/order/
      group-operation-catalog/taskgrouporderupdate, expression check, IPv6
      selection test, odhcpd clients, jobs trigger, boot status, enable, logs.
      Implemented in `src/cron.rs` + `src/api/cron.rs` with routes/auth
      allowlist in `src/api/{mod,modules}.rs` and state wiring in
      `src/state.rs`: full `CronItem` field surface (BootEnabled /
      LuckyStartEnabled omitted when false, BootDelaySeconds omitted at 0),
      Types 0-10 expression generation and official generation/validation
      errors, `NextRunAt` with TZif timezone support (default Asia/Shanghai),
      job normalization/options (shell/sleep/callweb null defaults, legacy
      Webhook/Command/Backup options preserved for core compatibility, unknown
      types normalised to `{}`), UUID sub-job keys, groups CRUD/reorder/
      collapse-state/delete task migration, task group order/task order,
      group-operation-catalog, IPv6 interface selection test, odhcpd error/path,
      jobs trigger, boot baseline/ready status, enable, expressioncheck,
      paginated logs/lastlogs and jobs trigger validation.
- [x] Runtime command/webhook execution, group operations, scheduler hot
      reload, timezone handling. Real shell/command, sleep, callweb HTTP
      (headers/method/body/timeout/success-content/bad-status/output), legacy
      Webhook, BackupConfigToEmail backup and legacy Command jobs; serial and
      parallel execution; manual/boot/lucky-start triggers with boot-id
      baseline detection (`.runtime/luckycron-boot-state.json`); Type 0 ONCE
      auto-disable; 250 ms scheduler with 750 ms catch-up window and hot-reload
      on enable/config/file changes; `RunState`/`ExecutionProgress`/timing and
      official-format logs; LKCF v2 persistence in `lucky_cron.lkcf` with
      restart restore and notify watcher.
- [x] Acceptance: `tests/e2e-cron.mjs` — **195 passed / 0 failed** covering
      auth, fresh baseline/boot status, initial logs/lastlogs, odhcpd shapes,
      expressioncheck messages, groups CRUD/order/collapse/delete migration,
      task CRUD/enable/validation/normalization/field surface, Types 0-10
      `NextRunAt` timezone assertions, real shell/command/webhook/callweb/
      sleep/backup side effects (file + local HTTP receiver), failure logs,
      trigger/job index/busy/429, scheduled repeat + disable + hot re-enable,
      Type 0 once auto-disable, taskgrouporderupdate/taskorderadjustment,
      catalog, IPv6 selection, logs pagination/lastlogs, LKCF persistence,
      same-boot vs new-boot Type 9/10/BootEnabled tasks and lucky-start startup
      triggers. Official parity `cron` fixture **7/7 matched, 0 diff**; core
      regression `tests/e2e.mjs` **338 passed, 0 failed** (Docker skipped, no
      daemon); official UI smoke **34 passed, 0 failed** including `#/cron`.
      Known limits: cron logs are the in-memory 5000-entry ring (reset to
      ServiceStarted on restart, matching restored-go); existing odhcpd lease
      files return path with an empty client list (no lease parser);
      group-operation-catalog is static module metadata with empty members;
      IOT DianDeng/Bemfa fields are schema-only; backup/config job writes a
      JSON copy under `backups/`.

### T7. LogsCenter
- [x] Log locations/storage roots, streams CRUD, owner/stream settings, memory
      limits, local file storage, retention/rotation, query filters/pagination,
      export/cleanup, stats/associations, storage inventory/operations, backup
      export/import/download, temp-ticket single use, and logscenter availability.
      Full dispatch/manager/FS layers in `src/api/logscenter.rs`,
      `src/logscenter.rs`, `src/logscenter_fs.rs`; module log sources are
      ingested through the LogStore sink (including cron lifecycle logs) with
      live append into memory rings + NDJSON/JSON catalog/manifest files.
- [x] Implemented `lucky_logscenter.lkcf` compatible config + real files
      (rotated `YYYY-MM-DD.N.ndjson` segments, optional headerless zstd
      `*.ndjson.zst` via `libzstd.so.1`, manual store/deflate ZIP backups,
      atomic manifests, seed 39 lucky records, retention scheduler and LKCF
      hot-reload watcher). Restart restores config, locations, stream settings,
      histories and disk sequences.
- [x] Acceptance: `tests/e2e-logscenter.mjs` — **320 passed / 0 failed**
      covering config validation/save, locations CRUD/validate/migration,
      stream settings/delete/local-files, module-log ingestion into real files,
      query pagination/keyword/level/time filters, export/download/temp tickets,
      storage preview/clear/compress/export + download, retention cleanup,
      backup export/import roundtrip + invalid zip handling, restart persistence,
      cron job lifecycle → `cron_module` logs, and external LKCF hot reload.
      Official parity `logscenter` fixture **5/5 matched, 0 diff**; core
      regression `tests/e2e.mjs` **338 passed, 0 failed** (Docker skipped, no
      daemon); official UI smoke **34 passed, 0 failed** including
      `#/logscenter`. Known limits: backup/storage jobs execute synchronously
      in-process (job API/cancel/download shapes retained but not persisted
      across restart); zstd depends on the host `libzstd.so.1`; manual ZIP
      reader/writer supports store/deflate only (no ZIP64/encryption); archive
      feature remains reserved while remote/archive config fields are
      validation/persistence-only, matching restored-go.

### T8. EventCenter and MessageChannels
- [x] Event definitions, automation rules/objects/actions/executions,
      attributes samples, action outbox, module-actions definitions/targets,
      gateway push, delivery-push test, storage cleanup, events/action
      executions. Implemented in `src/eventcenter.rs`,
      `src/eventcenter_action.rs`, `src/eventcenter_gateway.rs` and
      `src/api/eventcenter.rs` with embedded official catalogs under
      `src/data/ec_*.json`: 44 event specs, 11 detector specs, 73 event/action
      catalog entries with editor samples, 16 module definitions/targets,
      processors rev2, config/health/overview/onboarding/audit/incidents,
      events list/marker/detail/delete/test-preview/test-send/delivery-push,
      automation rules CRUD/get/test-match + objects, action instances
      CRUD/definitions/impact/draft preview+test, action/automation executions
      and outbox listing/preview/resolve, storage status/switch/preview/cleanup/
      runtime reset/resume, gateway connections probe/save/delete/test/
      directories/receipts, and login failure/success event ingestion with
      localized titles and auth markdown bodies. Supports real `http` and
      `script` action executors plus local gateway HTTP probe/test.
- [x] Message channels CRUD, queue settings/storage/waiting/cleanup, native
      templates trial, real senders (webhook/email/MQTT/etc. as exposed by
      official UI), test + delivery persistence. Implemented in
      `src/messagechannels.rs` and `src/api/messagechannels.rs` with embedded
      `src/data/mc_types.json` (12 channel types), `src/data/mc_catalog.json`
      (73 events, 51 command replies, 18 template functions, 7 reply channels)
      and `src/data/mc_config.json`: channel CRUD/order/bulk/export/import/
      credentials/test, 12-type capabilities/config schemas, delivery and
      network policy defaults, proxy/network-defaults persistence, queue
      settings/mode/storage/waiting/cleanup, message plans, native template
      effective/diagnostics/preview/trial/test (Go-template mini engine with
      auth event title/summary/markdown rendering), recipients + recipient
      templates + bindings, command replies, messaging capabilities/health/
      conversations/deliveries; real HTTP senders for dingtalk/feishu/wecom/
      gotify/synologychat/synologychatchannel/telegram and plain SMTP delivery
      (channel test against mock HTTP receivers). Persists channels, plans,
      bindings, deliveries and receipts across restart; legacy `/lucky/api`
      module CRUD for message-channels base and eventcenter automation-rules is
      delegated/merged for core compatibility.
- [x] Acceptance: `tests/e2e-message-event.mjs` — **461 passed / 0 failed**
      covering plans, channel order/bulk/version conflicts, network/proxy
      defaults, channel templates, SMTP/default policies, real mock-server
      channel/type tests and hot reload, native preview/trial/test idempotency,
      messaging health/capabilities/deliveries, action CRUD/drafts/impact/
      test executors, static catalogs, test-event preview/send, login event
      titles/summaries/optional-empty payloads, automation rules + test-match,
      execution pagination, config/processors persistence, storage
      switch/preview/cleanup/runtime-reset/resume, gateway connections/tests,
      event delete semantics, incidents/audit/onboarding, and restart
      persistence/resume. Official parity `messagechannels` fixture **8/8
      matched, 0 diff** and `eventcenter` fixture **15/15 matched, 0 diff**
      (full report **124/162 matched**, 38 diffs, 0 official errors, 4 rust
      errors); core regression `tests/e2e.mjs` **338 passed, 0 failed** (Docker
      skipped, no daemon); official UI smoke **34 passed, 0 failed** including
      `#/messagechannels` and `#/eventcenter`. Known limits: persistence uses
      plain JSON/LKCF-shaped files rather than official encrypted LKCF; default
      config/processors/network revisions are pinned to official literals while
      non-default revisions use synthetic hashes; `dingtalkapp`, `feishuapp`,
      `qqbot` and `weixinclaw` providers return `provider_not_implemented`,
      SMTP supports `tlsMode=none` only, and no MQTT sender exists in the
      official 12-type catalog; action executors cover `http`/`script` only,
      module-action steps fail `module_action_unsupported` and other step kinds
      `step_unsupported`; incidents are stored/listed but not generated by a
      detector pipeline; gateway push supports local HTTP protocol probe/
      directory/test/receipts but no long-lived reverse gateway transport.

### T9. FTP Server
- [x] Implement real FTP server: configure/users/roots/permissions, passive
      ports, start/stop/status, valid/invalid login, LIST/RETR/STOR/DELE/MKD/
      RMD/RNFR/RNTO, logs, hot reload, persistence. Real Tokio FTP/FTPS daemon
      (`src/ftp.rs`) with multi-mount virtual roots, local/store mounts, read-only
      users/mounts, active/passive modes (PASV/EPSV/PORT/EPRT), LIST/NLST/MLSD/
      MLST/SIZE/MDTM/MFMT/REST/APPE/SITE CHMOD/HASH/STAT, explicit AUTH TLS and
      implicit TLS, official config normalization/defaults (including trailing
      `DisableLISTArgs ` key), passive-range validation, config persistence in
      `lucky.json`, hot reload/reload connection teardown, in-memory paginated
      logs, storage add/update/delete callback logs, and auth-guarded
      `/api/ftpserver/{configure,status,logs}` matching official shapes.
- [x] Acceptance: `tests/e2e-ftpserver.mjs` — **136 passed / 0 failed** (raw FTP
  protocol assertions: PASV/EPSV/PORT/EPRT data connections, upload/download/
  append/delete/MKD/RMD/RNFR/RNTO, wrong credentials/pre-login guards, path
  traversal rejection, passive port range, command toggles, FTPS explicit +
  implicit, configure/status/logs API parity, hot reload connection teardown,
  store-mount callback logs, restart persistence + auto-start); parity
  `ftpserver` fixture **3/3 matched, 0 diff**; core regression **345/0**;
  official UI smoke **34/0** (including `#/ftpserver`).
  (Acceptance suite is dedicated `tests/e2e-ftpserver.mjs`.)

### T10. WebDAV
- [x] Implemented real WebDAV server in `src/webdav.rs` with config/status/
      logs API parity (`configure` GET/PUT/POST validation, defaults,
      UserName/Modify/MountList normalization, paginated ring-buffer logs),
      Basic auth, per-user prefixes/read-only/disable/XML front types, local
      mounts + multi-mount virtual root, trust host list, path traversal
      safety, and a tokio/hyper data plane supporting OPTIONS, PROPFIND
      (depth 0/1/infinity), GET/HEAD with single Range/206/416, PUT, DELETE,
      MKCOL, COPY, MOVE (Overwrite F/412), PROPPATCH, LOCK/UNLOCK. HTTP and
      self-signed TLS listeners share config hot reload and restart startup;
      config persists in `lucky.json`. Covered by `tests/e2e-webdav.mjs`
      (**174 passed / 0 failed**), parity webdav fixture **2/2 matched**.
- Acceptance: `tests/e2e-webdav.mjs` — raw WebDAV method assertions, auth
      failures, nested collections, copy/move, restart persistence, logs;
      official UI WebDAV page smoke (`#/webdav`, full smoke **34/0**). Core
      regression `tests/e2e.mjs` **338/0** with Docker checks skipped where
      no daemon is available (345/0 with Docker).

### T11. StorageManagement
- [x] List/litelist/items/order adjustment, enable, logs, AliyunPan auth flow
      and auth check, storage roots browse/read/write/upload/download/rename/
      copy/move/delete, path safety. Implemented real `StorageManager` and
      LocalPathBrowser in `src/storage.rs` + handlers/routes in
      `src/api/{mod,modules}.rs`: local/WebDAV/AliyunPan item normalization,
      validation and computed `Info`/`MountMsg`; official list/litelist/
      enable/logs/itemorderadjustment shapes and errors; `lastlogs`,
      `mountlistcheck` and mockable AliyunPan OAuth authorize/poll/callback
      flow (no external network); LKCF v2 persistence in
      `lucky_storagemanagement.lkcf` with restart load, config mirroring and
      file/config watch hot reload; FTP store-change callbacks; real
      `local-path-browser` roots/list/mkdir/rename/delete (dirs-first
      metadata, `showFiles`, `confirmName`, Go-style errors) plus admin
      read/stat/write/download/copy/move helpers; root-confined storage root
      operations (`/api/storagemanagement/root/{key}/{op}`) with lexical
      traversal rejection, symlink canonical confinement, disabled/read-only
      enforcement and real filesystem browse/read/write/upload/download/rename/
      copy/move/delete/mkdir/stat; WebDAV `Type=store` mounts resolve live
      enabled local storage items as mount roots with combined writable
      enforcement and hot reload.
- [x] Acceptance: `tests/e2e-storage.mjs` — **172 passed / 0 failed**
  (real temp-root filesystem operations, traversal + symlink escape rejection,
  read-only/disabled enforcement, validation/errors, order/enable/litelist,
  logs pagination/lastlogs, AliyunPan mock auth flow, storage root file API,
  WebDAV store mount browse/read/write/upload/copy/move/delete, live
  writable/path/enable hot reload, LKCF persistence across restart, auth
  enforcement and official frontend served); dedicated parity `storage`
  fixture **6/6 matched, 0 diff** (`--use-fixtures --only storage`); core
  regression `tests/e2e.mjs` **338/0** (Docker skipped,
  `DOCKER_HOST=unix:///tmp/no-docker.sock`); FTP regression
  `tests/e2e-ftpserver.mjs` **136/0**; WebDAV regression
  `tests/e2e-webdav.mjs` **174/0**; official UI smoke **34/0** including
  `#/storagemanagement`.
  Known bounds: AliyunPan token exchange is intentionally mocked/local (no
  external network); WebDAV `Type=store` mounts support enabled local
  storage items only (remote WebDAV/AliyunPan items expose metadata/litelist
  but not local VFS operations); `mountlistcheck` validates item shape only
  and does not perform OS-level mounts; storage/auth-pending logs/keys are
  in-memory while items and issued authorization tokens persist in LKCF.

### T12. IPDB, IPFilter, IngressProtection and SecurityGroups
- [x] IPDB complete for the official `/api/ipdb` surface: item/itemorder
      CRUD with legacy `POST /api/ipdb/items` and `DELETE /api/ipdb/item/<key>`
      compatibility, `configure`, IPv4/IPv6 `query`, `avalidDBFiles`,
      `dbfile` browse/download/validate, upload/list/delete, update source/
      policy/manual update (sync, background cancel, test-IP), update runs,
      download tasks create/list/cancel/delete and WebSocket
      `download-tasks/stream`, logs, format/database validation and Go-exact
      error/ret messages; LKCF persistence/hot reload and a mockable local HTTP
      provider for update/download tests (`src/ipdb.rs`).
- [x] IPFilter (T13a scoped task; all 29 official routes): lists/lite,
      subrule lists/order, rules CRUD (revisions/metadataOnly/subnet policy
      validation), bans/ban-history/export/ban-settings, diagnose, rule-log,
      collections metadata/bind, member records/summary/remove/bulk/exact,
      portal target, porttrap config/stats/blockedips/logs, auto-record-IP;
      IPv4/IPv6/exact/CIDR/range parsing and matching with IPv4-mapped unmap;
      real proxy gating (globalblacklist always enforced, per-rule
      blacklist/whitelist, active manual/automatic bans); port-trap TCP
      listener capture, automatic ban, webhook notification and blocked-IP
      storage/export/search/clear; LevelDB-compatible `ipfilterdb`/
      `porttrapdb` plus `lucky_ipfilter.lkcf` LKCF v2 full snapshot with
      external hot reload and fallback restore; restart persistence.
      Acceptance: `tests/e2e-ipfilter.mjs` **304/0**, parity `ipfilter`
      **11/11 matched, 0 diff**, core regression **338/0**, official UI smoke
      **34/0** including `#/ipfilter` and `#/porttrap`.
      Known bounds: no `blocked_ips_by_time` per-rule counter exists in
      restored-go and remains absent; collection-backed subrules are metadata/
      CRUD only (no member match store in restored-go); port-trap UDP listeners
      and script execution are not implemented (UDP disabled in restored-go,
      scripts stored only) while TCP capture/auto-ban/webhook are Rust runtime
      extensions beyond restored-go's bind-only listener; legacy core-compat
      payloads `{"configure":{...}}` for porttrapconf and simplified rule PUT
      with `Members:[...]` (without EditRevision) are accepted alongside the
      official shapes; IPv4/IPv6 range matching and full LKCF snapshot are
      deliberate extensions.
- [x] IngressProtection runtime complete for official
      `/api/ingress-protection` routes and Go-exact config defaults (v4/v5)/
      validation: config GET/PUT with revision/CIDR confirmation conflicts,
      capabilities/manifests/presets, blocks/unblock/closeExisting/clear,
      runtime counters/33 runtime endpoints, connections paging/close,
      endpoint close, UDP sessions/close, ip-groups close, exemptions preview
      with IPDB lookup, history snapshot/filter/timezone/clear/recent
      decisions, safe-entry probe accounting; live admin request connection
      accounting, LKCF + `ingress-history/history.json` persistence, restart
      load and external `lucky.json` hot reload (`src/ingressprotection.rs`,
      embedded `src/data/ingressprotection_*.json`). Policy/runtime accounting
      tracks control-plane requests and probes; no separate proxy data-plane
      gate was added because restored-go/proxy exposes no such hook.
- [x] SecurityGroups complete for official `/api/security-groups` surface:
      groups/lite/users/user mounts/oauth-users/grants CRUD + enable/order,
      TTL/scope/binding/mount/conflict validation with Go-exact errors,
      identity catalog + binding preview/apply bind/migrate/update/transfer/
      unbind, 600 s preview tokens, MD4 SMB NTLM and bcrypt-shaped password
      hashes, LKCF v2 (`lucky_securitygroups.lkcf`) persistence, restart and
      external/config `securityGroups` hot reload, and config mirroring so
      webservice/proxy security-group fields round-trip; no runtime group
      login gate was added where restored-go/oracle exposes none
      (`src/securitygroups.rs`).
- [x] Acceptance: `tests/e2e-protection.mjs` — **502 passed / 0 failed**
      (IngressProtection 169, IPDB 155, SecurityGroups 176), including CRUD/
      validation/order/enable, hot reload + restart persistence, IPDB mock
      local HTTP provider, ingress request/connection/probe accounting and
      history; dedicated parity `--use-fixtures --only
      ipdb,ingressprotection,securitygroups` **18/18 matched, 0 diff** (IPDB
      5/5, IngressProtection 7/7, SecurityGroups 6/6); core regression
      `DOCKER_HOST=unix:///tmp/no-docker.sock node tests/e2e.mjs` — **338
      passed / 0 failed**; official UI smoke — **34 passed / 0 failed**
      including `#/ipdb`, `#/ingress-protection`, `#/securitygroups`.
  Known bounds: IPFilter remains pending (T12's IPFilter bullet above);
  SecurityGroups password hashes are bcrypt-shaped without a vendored bcrypt
  crate; IngressProtection live counters/connections/UDP sessions are
  ephemeral while config, blocked prefixes and history persist in LKCF/
  `ingress-history/history.json`; no proxy data-plane interception hook
  exists beyond control-plane request accounting.

- [x] IPFilter acceptance: `tests/e2e-ipfilter.mjs` **304/0**, parity `ipfilter`
      **11/11 matched, 0 diff**, core regression **338/0**, official UI smoke
      **34/0** including `#/ipfilter` and `#/porttrap`.
      Known bounds: no `blocked_ips_by_time` per-rule counter exists in
      restored-go and remains absent; collection-backed subrules are metadata/
      CRUD only (no member match store in restored-go); port-trap UDP listeners
      and script execution are not implemented (UDP disabled in restored-go,
      scripts stored only) while TCP capture/auto-ban/webhook are Rust runtime
      extensions beyond restored-go's bind-only listener; legacy core-compat
      payloads `{"configure":{...}}` for porttrapconf and simplified rule PUT
      with `Members:[...]` (without EditRevision) are accepted alongside the
      official shapes; IPv4/IPv6 range matching and full LKCF snapshot are
      deliberate extensions.

### T13. NativePasskey, ThirdPartyAuthManager and LuckyID
> Note: T13a (IPFilter) and T13b (IngressProtection + SecurityGroups) are
> delivered and recorded under T12 above.
- [x] NativePasskey: config/state/entries/domains/users/credentials
      CRUD/enable, enrollment links/status/exchange/finish, logs, encrypted
      transfer export/preview/import, bridge check, real WebAuthn registration
      and login verification (ES256/RS256/Ed25519; none/packed/android-key/
      apple/fido-u2f attestations; challenge/clientDataJSON, origin and rpIdHash
      checks, signCount regression detection, COSE credential storage),
      LKCF v2 persistence in `lucky_nativepasskey.lkcf`, live reload through
      management APIs, restart persistence; public bridge serving endpoints
      `/api/passkey/availability`, `/api/passkey/login/begin|finish`,
      `/api/login/passkey/begin|finish` and enrollment page/exchange/finish at
      `/_lucky/passkey/enroll`.
- [x] ThirdPartyAuthManager: OIDC/OAuth provider config with strict validation
      and Go-compatible error bodies, display-name normalization/79-byte
      rune-boundary cap, third-party account CRUD/masking/order adjustment,
      auth-page/LoginPageConfig flags, OAuth relay tmpcode/status/userinfo/
      callback/login, local mockable OIDC authorization-code flow with real
      token exchange + bearer userinfo + cached identity, TOTP 2FA and
      SkipTwoFA, temp tickets/session invalidation, SafeURL gating, logs
      pagination/masking, LKCF persistence in `lucky_thirdparty.lkcf`
      including OIDC client secret, restart persistence; pure-Rust bcrypt
      secret hashes for LuckyID/TPA secrets and admin passwords.
- [x] LuckyID: state/config validation with official error codes and ordering,
      application CRUD + client-secret bcrypt hashes + secret reset +
      web-callback validation, account/channel binding (application users,
      channelPolicies, policyChannels catalog), login-bans list/delete/status,
      login ban enforcement in the admin login path (threshold/window/ban,
      IPv4/IPv6 prefix keys, whitelist CIDRs, failure clear on success),
      sessions list/delete, passkey profiles, logs reset/persistence,
      LKCF v2 persistence in `lucky_luckyid.lkcf`, restart persistence.
- [x] Acceptance: `tests/e2e-auth-advanced.mjs` — **234 passed / 0 failed**
      (soft P-256/RS256 WebAuthn authenticator registration + assertions,
      replay/origin/rpId/signature rejection, credential CRUD, enrollment
      links, transfer bundle export/preview/import validation, local mock
      OIDC provider with real authorization-code/token/userinfo flow and
      restart callback using persisted secret, OIDC login allowlist/all/skip-
      2FA/TOTP flows, SafeURL/SafeVia gating, LuckyID config/app validation,
      login-ban enforcement + whitelist + unban + threshold isolation, logs,
      live hot-reload updates, restart persistence).
      Dedicated parity `--only nativepasskey,thirdPartyAuthManager,luckyid`
      **13/13 matched, 0 diffs, 0 official errors, 0 rust errors**
      (nativepasskey 4/4, thirdPartyAuthManager 3/3, luckyid 6/6);
      restored-go e2e harnesses **166/0**, **194/0**, **134/0**;
      core regression `tests/e2e.mjs` **338/0** (Docker skipped,
      `DOCKER_HOST=unix:///tmp/no-docker.sock`); official UI smoke **34/0**
      including `#/nativepasskey`, `#/thirdPartyAuthManager`, `#/luckyid`.
- Known deliberate deviations/gaps:
  * restored-go exposes NativePasskey reverse-proxy entry catalog/domain
    management and bridge/check but no proxy data-plane handler for
    `nativePasskeyBridge` subrules; this implementation keeps that entry
    management and serves the real public bridge/enrollment/login HTTP
    endpoints directly rather than intercepting traffic on a reverse-proxy
    listener.
  * No external file watcher is installed for module LKCF files (restored-go
    has none either); "hot reload" means live management-API/config changes
    apply immediately and survive restart. NativePasskey enrollment tickets
    are intentionally restart-invalidated (`restartInvalidates:true`);
    LuckyID login-ban/failure state is in-memory like restored-go; TPA logs
    and OAuth temp caches are in-memory while config/users/OIDC secret persist.
  * Local OIDC derives token/userinfo endpoints from the configured
    authorization endpoint (`/authorize`, `/auth`, or parent directory) since
    the restored-go config has no separate token/userinfo fields; real token
    POST + userinfo GET are performed and failures surface on status/callback.
  * RWK/PSL validation uses a compact built-in multi-label suffix table with
    last-label fallback rather than Go's full public-suffix list.
  * Legacy compatibility shims are kept for the existing SPA smoke surface:
    bare `/lucky/LoginPageConfig` returns 404 with the LoginPageConfig JSON
    body (the Vue console's query-string poll gets 200; canonical
    `/LoginPageConfig` stays 200); `/lucky/api/luckyid` returns a benign
    200 JSON status while canonical `/api/luckyid` root stays 404; empty
    `bridge/check {}` is a ret0 no-op; legacy TPA `{Key,Name}` create and
    JSON-body `DELETE /list` and legacy NativePasskey `{Key,RPID}` entries
    are accepted alongside the strict official validation paths.

### T14. WebTerminal
- [x] WebTerminal module complete for the official 3.10 API surface:
      session config GET/PUT (strict validation), shells enumeration, global
      shortcuts GET/PUT, split layout GET/PUT/DELETE, logs pagination, local/
      SSH/telnet connection CRUD with validation/secret masking/secret
      preservation, quick-access dirs, SSH host-key trust/reset with target
      checks, connection reorder/delete, connection test (local/telnet/SSH
      dial), session list/detail/remark/stats/delete and filebrowser support,
      temp-ticket-bound connect/attach WebSocket with replay buffer, resize,
      text/binary input, ping/close/exit handling, detach/re-attach, maxSessions
      and bufferSize enforcement, real local PTY shell sessions and telnet
      IAC/NAWS/auto-login sessions, local SFTP/filebrowser list/resolve-link/
      read/write/mkdir/touch/remove/rename/copy/chmod/compress/decompress/
      preview-archive/upload/upload-streaming/download.withoutcompression and
      authenticated search WebSocket, LKCF v2 persistence in
      `lucky_webterminal.lkcf` with hot reload and restart load.
- [x] Acceptance: `tests/e2e-webterminal.mjs` — **174 passed / 0 failed**
  (config validation, auth + one-time method/path-bound temp-ticket
  rejection, real local PTY echo/interactive output/binary input/resize/exit,
  two concurrent local sessions with output isolation and maxSessions cap,
  attach/replay/detach, connection delete session cleanup, connection/shortcut
  order + CRUD, logs pagination, local SFTP file operations/archive/upload/
  download/search WS, telnet NAWS/auto-login, LKCF restart persistence);
  dedicated parity `webterminal` fixture **7/7 matched, 0 diff**
  (`--use-fixtures --only webterminal`); core regression `tests/e2e.mjs`
  **338/0** (Docker skipped, `DOCKER_HOST=unix:///tmp/no-docker.sock`);
  official UI smoke **34/0** including `#/webterminal`.
  Known bounds: SSH connection test/connect dials proxy/TCP and reports the
  generic `connection failed: SSH connection failed` instead of a full SSH
  handshake, and remote SSH-backed SFTP operations return the documented
  `SFTP not supported` response while local PTY/SFTP operations are complete;
  `idleTimeout`/`sessionKeepAlive`/`heartbeatInterval` are persisted/validated
  but not enforced as background timers (matching restored-go); logs are
  in-memory while config/connections/shortcuts/layout persist in LKCF.

### T15. IconLib, LuckyPanel/LightPanel and remaining modules
- [x] IconLib complete (sources CRUD/enable/delete, local+HTTP HTML/JSON
      browse, icon proxy/content-type/cache, logs pagination, persistence;
      `tests/e2e-iconlib.mjs` **51/0**, parity iconlib **2/2**, official
      route set incl. `/iconlib/sources/{key}/enable/{enabled}`).
- [x] LuckyPanel/LightPanel and T15 `/api/webservice` scope complete:
      configtemplate, navigation-intent, `/api/lightpanel/v1/*` panels/images/
      themes/backgrounds/about-content/frontend-preferences/loginappearance,
      plus `/api/webservice` discovery, statistics (capabilities/daily/geo/
      import/waf/connections/recent-ips/events), webauth sessions, CGI, rule
      logs/backend-errors/backend-pool, tipinfo/tipread, frontend-state,
      settings, user-agent-filter and removed-route plain 404s. Restart
      persistence is covered for backend state. `tests/e2e-misc.mjs`:
      **404 passed / 0 failed**; parity luckypanel fixture **2/2 matched**.
      Message channels/eventcenter full parity remains deferred to T8 and
      WebTerminal is tracked under T14; the T15 message-callback-channels
      surface is covered.
- [x] Official route audit regenerated in `tests/parity/route_inventory.json`
      and `tests/parity/ROUTE_INVENTORY.md`: 619 official backend routes ->
      427 implemented with dedicated handlers, 35 classified `generic_stub`
      (documented secondary/control compatibility stubs; no T15 primary route
      uses `generic_ok`/`generic_list_ok`), 35 wildcard-covered, 55 deferred
      (messagechannels -> T8, webterminal -> T14), 3 intentionally
      unsupported/removed oracle-404 routes, and 64 remaining gaps explicitly
      listed by module. 568 Rust routes total (500 matched directly, 35
      wildcard-covered, 119 missing documented, 38 extra Rust routes).
- Acceptance: `tests/e2e-misc.mjs` **404/0**; parity luckypanel **2/2**;
      core regression `tests/e2e.mjs` **338/0** with Docker skipped via
      `DOCKER_HOST=unix:///tmp/no-docker.sock`; official UI smoke **34/0**.
      Route coverage report shows all official module routes either covered or
      explicitly documented.

### T16. Official Vue console full UI acceptance — complete
- [x] `/lucky/official/` login and all module pages/routes render with real
      data from Rust backend, no console errors, no 4xx/5xx (except
      intentionally documented). Expanded `tests/ui-official-e2e.mjs`:
      **107 passed / 0 failed** across **37/37** route states (33 official Vue
      router entries incl. login, root redirect, `#/systemfirewall` alias and
      catch-all redirect, plus 4 query detail views), **18 interaction flows**
      (protobuf status WS telemetry, settings save + reload persistence,
      WebService rule create + reload, Cron create + reload, DDNS provider
      catalog drawer, SSL/message-channel dialogs, portforward/STUN/WOL/
      storage/securitygroups/ipdb/ipfilter/luckypanel add dialogs, logs/about,
      logout + protected redirect, HTTPS login) and **52 JPEG screenshots
      (2.33 MiB)** in `tests/parity/screenshots/` (default `UI_SHOTS`;
      env/args configurable HTTP 19601, HTTPS 19602, CDP 9222; reports in
      `tests/parity/UI_OFFICIAL_E2E.md` + `ui_official_e2e.json`). External
      HTTPS is blocked in the browser; local HTTPS sidecar is verified including
      official `sw.js`/`manifest.webmanifest`/`logo.svg` assets. Benign 4xx
      allowlist documented in the harness (Docker socket/daemon, host firewall
      capability, optional network-interface probes): **0 hits** on fresh Linux.
      Backend fixes exposed by UI acceptance: official session base
      URL/token persistence (`web/official.html`), gzip protobuf status WS
      payload (`/lucky/api/status/ws`), official asset routes, TLS sidecar
      (`LUCKY_HTTPS_LISTEN`), create-or-update subrule config
      (`PUT /api/webservice/{rule_key}/{sub_key}/config`), and WASM-compat
      `GET /api/ddns` task-list bridge. Shared CDP helpers extracted to
      `scripts/parity-ui-helpers.mjs` (smoke refactored to reuse them).
- [ ] Optionally expand Rust/Yew WASM console pages for modules that still
      only exist in `/lucky/official/`; default `/lucky/` remains pure Rust.
      Deferred (optional): no module expansion in T16; existing WASM console
      stays green via the two compatibility fixes above.
- Acceptance: expanded `tests/ui-official-e2e.mjs` **107/0** (37 route
      states, 18 flows, 52 screenshots / 2.33 MiB); official smoke
      `scripts/parity-ui-smoke.mjs` **34/0**; WASM `tests/ui-e2e.mjs`
      **49/0**; core `tests/e2e.mjs` **338/0** (Docker skipped via
      `DOCKER_HOST=unix:///tmp/no-docker.sock`); affected parity snapshots
      `ddns` **11/11** + `reverseproxy` **13/13** (**24/24 matched, 0 diffs**).
      Residual gaps: `/lucky/api/status/module-overview` still returns an empty
      modules list (status page renders live WS/host/resource/network/ingress
      data); message-channel senders/event-center automation runtime remain
      backend parity gaps; Docker has no official 3.10.0 Vue route.

### T17. Packaging, performance and release — local release complete (push & env-blocked items noted)
- [x] Static musl x86_64 build + UPX artifact:
      `dist/lucky-rs-linux-x86_64-musl.raw` **32,314,624 bytes** (~30.8 MiB,
      SHA-256 `f01ee3cbce75ae1616e6d873b8c96b9b509608dce6b9b86f40f8151b1cb44d22`);
      UPX 5.3.1 `--best --lzma` `dist/lucky-rs-linux-x86_64-musl`
      **8,904,140 bytes** (8.5 MiB, 27.55% of raw, ~72.5% smaller, SHA-256
      `5b1646660de34c767736a3a7716846c825a72db226c40e9c9d50ec284f73c6a2`,
      `upx -t` OK). Raw ELF is fully static (no `PT_INTERP`), and LogsCenter
      + compressed LKCF zstd now use the statically linked `zstd` crate
      (commit `aa5f163`) so there is no `libzstd.so.1` runtime dependency on
      OpenWRT/musl. Rebuilt `dist/h3_client` (2,501,472 bytes, SHA-256
      `06b30688816bae4cfe45162391763e3c3c9e39b59da5c6609efe899e1f90b69f`)
      and `dist/h3_bench` (2,547,872 bytes, SHA-256
      `0dbc9699195e191b5c97f1761d9bf1240fb22aeca8a25beba2dc61dd00a77e9f`).
      Startup spawn-to-first-admin-200 (fresh data dir, median of 3):
      **757 ms raw**, **1,690 ms UPX**.
- [x] ARM / RISC-V cross-builds (`scripts/build-cross.sh`, Zig + rust-lld):
      fully static musl binaries for `aarch64-unknown-linux-musl` (Raspberry Pi
      3/4/5 64-bit), `armv7-unknown-linux-musleabihf` (Pi 2/3/4 32-bit,
      `-mcpu=cortex_a7` NEON/VFPv4), `riscv64gc-unknown-linux-musl` (RV64GC,
      needs `+crt-static`) and `x86_64`. Each was exercised under qemu-user
      (qemu 7.2 static) with the restored-go `e2e_core.mjs` (49/0, incl. HTTPS
      admin listener) and `e2e_g25.mjs` (183/0). Build notes: `armv7` uses thin
      LTO (fat LTO peaked >5 GiB RSS on this 8 GiB host); `riscv64` uses LTO
      off, `ring` crate `opt-level=0` and ring C forced to `-O3` to work around
      a rustc/LLVM riscv64 miscompilation of ring's Rust glue at opt-level >= 1
      (TLS handshake records failed with bad MAC; reproduced with an isolated
      rustls server). MIPS Rust targets are not available in rustup (the Go
      reconstruction does cross-build mips/mipsle/mips64le).
- [x] HTTP/1.1 + HTTP/3 benchmarks after feature completion, final static raw
      artifact, 2 vCPU / ~8.2 GiB container, loopback, Tokio/epoll data plane
      (seccomp blocks io_uring):
      - HTTP/1.1 (`tests/bench.mjs`, 64 keep-alive conns, 5 s):
        `/lucky/manifest.webmanifest` **32,523 req, 0 err, 6,502 rps**
        (p50 8.22 ms, p99 31.48 ms);
        `/lucky/` **32,578 req, 0 err, 6,512 rps** (p50 8.20 ms, p99 27.60 ms).
      - HTTP/3 (`examples/h3_bench`, 16 QUIC conns, 2 s):
        textoutput **33,046 req, 0 err, 16,517 rps**;
        fileServer 8 KiB **17,002 req, 0 err, 8,497 rps** (139.28 MB in 2.00 s,
        ~69.6 MB/s); reverseproxy **8,800 req, 0 err, 4,396 rps** (local
        Node.js HTTP/1.1 upstream/client-bound).
- [ ] io_uring benchmark: not executable in this workspace container because
      seccomp blocks `io_uring_setup`; `LUCKY_IO_URING=1` probe/fallback was
      verified and the monoio data plane lives in `src/proxy/uring.rs`.
      Benchmark/run it on a host or sibling container with
      `--security-opt seccomp=unconfined` and `kernel.io_uring_disabled=0`.
- [ ] Docker runtime image: not built in this workspace because the host Docker
      daemon is stale after a host crash (the stale socket must not be touched).
      `Dockerfile` + `scripts/docker-build.sh`/`docker-e2e.sh` (including UPX
      `dist/` export and UPX disable switch) remain for daemon-enabled hosts;
      the final static artifact was built directly with `scripts/build-openwrt.sh`
      + UPX and verified natively. Earlier Docker distro matrix (alpine:3.20 +
      ubuntu 20.04/22.04/24.04 + debian 12/13-slim) passed on the static layout.
- [x] All 18 E2E suites **0 failed** against both the final `.raw` and the UPX
      binary: core 338, ssl 161, ftpserver 136, webdav 174, iconlib 51, misc 404,
      storage 172, cron 195, l4wol 199 (UPX standalone re-run after a known
      batch `ERR:ECONNRESET` flake; raw 199), ddns 414, logscenter 320 (static
      zstd fix validated on musl), webterminal 174, ipfilter 304, protection 502,
      webservice 360, auth-advanced 234, message-event 461, http3 30. Browser UI
      on final raw: WASM UI **49/0**, official Vue UI E2E **107/0** (37 route
      states, 18 flows, 52 screenshots), official smoke **34/0**. Parity
      snapshot on final raw: **159/162 matched, 3 diffs, 0 official errors,
      0 rust errors** (remaining diffs are environment-specific core
      netinterfaces/HWAddr and logscenter in-memory record count 42 vs 43).
- [x] README sync: sizes/checksums/startup, benchmark table, `LUCKY_HTTPS_LISTEN`,
      static zstd note, T16 UI rows, T17 release state, Docker/io_uring
      limitations.
- [x] Push to GitHub: credentials re-provisioned and persisted under
      `/workspace/.lucky-rs-git-credentials` (mode 600, outside the repo);
      `main` pushed, release `v3.10.0-rs` created with
      `lucky-rs-linux-x86_64-musl`, `lucky-rs-linux-x86_64-musl.raw` and
      `SHA256SUMS.txt` assets.
- Acceptance: local acceptance met except items explicitly blocked by the
      workspace environment (Docker daemon, io_uring seccomp); optional ARM/MIPS
      cross-builds are now covered for Rust ARM/RISC-V (`aarch64`, `armv7`,
      `riscv64`) as well as Go MIPS, with hardware deployment still requiring a
      real device.
- [x] **System-level OpenWrt x86_64 VM smoke test** (`scripts/test-openwrt-vm.mjs`,
      `scripts/docker-vm-test.sh`, Dockerfile `vm-test` target): boots an
      OpenWrt x86_64 combined image under QEMU (KVM + `kernel-irqchip=split`
      when `/dev/kvm` is available, TCG fallback), installs the static musl
      binary + `web/` + `scripts/openwrt/lucky.init` inside the guest, starts
      the procd service and verifies `/LoginPageConfig` (ret=0) and the official
      UI served from `/etc/lucky-web`. Verified locally with both OpenWrt 24.10.4
      and the openwrt-7.X release image under KVM and TCG; QEMU/e2fsprogs live in
      the container, so the host only needs Docker + optional `/dev/kvm`.
      `scripts/openwrt/lucky.init` now passes `-cd /etc/lucky -web /etc/lucky-web`
      and procd env vars so a fresh deploy actually finds the web assets.

### T18. Docker management panel + live official frontend (post-T17)
- [x] **Live official frontend build synced** — replaced bundled `web/static/`
      with the live official frontend from the 16601 server (238 JS chunks,
      383 static files, `lucky_main-BgJxAnwy.js` incl. DockerManagement),
      regenerated `web/official.html` with the base-URL bootstrap
      (`app_lucky_currentBaseURL` / `app_lucky_lucky.currentBaseURL`), updated
      hash assertions and route inventory; `#/docker` resolves to
      `#/docker#containers` and is accepted by tolerant hash checks.
- [x] **Docker module registered as 25th module** — `/api/modules/list` now
      returns 25 modules (official order, Docker management verified flag);
      module counts updated in Rust and restored-go harness tests.
- [x] **Docker Engine API backend implemented** (142 `/docker` route
      registrations + catch-all; real `/var/run/docker.sock` integration):
      container inspect/list/create/actions, **edit+recreate** with config URL
      merge and `request_key` idempotency, logs, metrics-schema-v1 stats +
      cached/all-stats, processes (BusyBox `ps` fallback `aux`/`w`, nested
      `processes.Titles/Processes`), labels, container **file manager** (18
      endpoints: list/read/download/write/upload/mkdir/touch/rename/chmod/
      delete/copy/search/resolve-link/preview-archive/compress/decompress/
      compress-async/decompress-async via Docker exec + archive + hand-built
      tar), container groups/sort config, images list/inspect/pull/remove/tag/
      history/tags/containers/upgrade-status, networks, volumes + **volume
      export/import and backups** (async queue, download/upload/restore/delete,
      helper container + archive gzip), **Compose** (projects, config
      read/save + sha256 revision conflict, preflight `schema_version:1`
      `v2:<sha256>` validation, discover, YAML via `serde_yaml`, async
      up/down/start/stop/restart deploy with networks/volumes/env/ports/labels,
      ps/logs, backup/list/download/upload/restore/delete-all, restore import,
      Dockerfile read/save), tasks, monitor, prune, registry mirrors/
      credentials, settings paths/list, nodes capabilities. Default config
      paths are populated under `<data_dir>/docker-data`.
- [x] **换底层镜像 (image upgrade) pipeline** — `images/upgrade-check` and
      `upgrade-check-metadata` compare local `RepoDigests` against the daemon's
      `/distribution/{name}/json` manifest digest, detect **container image
      drift** (tag repointed while containers still run the old image; matched
      through `Config.Image` because Docker rewrites `Container.Image` to the
      image ID after a retag) and fall back to `pull_required` when the
      registry is unreachable (cached failure for 60 s); `upgrade-status`
      returns `{ret:0,data:{<image_id>:{image_refs,has_update,check_method,
      check_time,local_digest,remote_digest,reference_checks,dismissed}}}`;
      `upgrade-check-ws` streams `progress`/`complete`/`cancelled` with
      temp-access tickets and ping/pong; `upgrade-plan` returns
      `schema_version:1` + `revision` + `request.plan_revision` + per-container
      `upgrade`/`rebuild` rows (self-container flagged); `upgrade-containers-async`
      pulls the target image, recreates each container through the edit/recreate
      engine preserving env/binds/user networks/labels/ports/restart policy, and
      reports `upgraded`/`rebuilt`/`skipped`/`failed` rows + `old_image_ids`.
      Self-update is reported as `skipped` with
      `self_container_requires_manual_restart` (documented limitation: the
      admin process is not replaced by an external updater). Backup tags use
      the official `repo:tag_YYYYMMDD_<8hex>_luckydocker` form. Container edit
      now pulls a missing target image before touching the old container
      (`code:"image_pull_failed"`), so changing a container's base image from
      the edit dialog works.
- [x] **Go reconstruction published as a branch** — the `restored-go/` tree is
      also published standalone on the `restored-go` branch (repository root =
      this directory, 142 files, Go 1.27.4, `GO_BIN=go ./build.sh`,
      `go test ./...`), verified by a fresh shallow clone that builds and runs
      (then 24 modules, login/`/api/info` = go1.27.4; now 25 after the Docker
      module port). Its static binary
      `lucky-restored-go-linux-amd64` (20,144,288 B, sha256
      `b45e24551d2939d770a96691080d07a9d1a55a31b175fcced87f53629e93280b`) is a
      release asset and passes all behavioural suites (27 suites after the
      Docker port). The module-inventory
      assertions in `restored-go/test/e2e_core.mjs` and `e2e_g25.mjs` were
      first relaxed to accept 24 (Go) or 25 (Rust) modules and are now back to
      a strict 25 after the Go Docker port, so the same harness validates both
      binaries.
- [x] **Go reconstruction now also implements the Docker module (25/25)** —
      `restored-go/` ported the whole first-class Docker management surface
      (real Engine API over the Unix socket): containers/lifecycle/stats/logs/
      processes/edit-recreate, container file manager, images
      (build/build-from-zip/build-from-git/import/load/push/filesystem/tag/
      pull/remove), the image upgrade ("换底层镜像") pipeline with digest +
      container-drift detection, `upgrade-plan` revisions, async execution and
      the temp-ticket WebSocket check, volumes (import/export + async
      backups/download/upload/restore/delete) and networks, compose
      (yaml.v3 parser, project store, preflight, up/down/start/stop/restart,
      ps/logs, backups/restore/import, Dockerfile), tasks, monitor, prune,
      registry, settings and groups. `data/modules_list.json` now reports 25
      modules with `docker` (`Docker管理`), and the shared module-inventory
      assertions in `restored-go/test/e2e_core.mjs` / `e2e_g25.mjs` are strict
      25 again so the same harness validates the Go binary and the Rust
      binary. New `restored-go/test/e2e_docker.mjs` = **106/0**; full
      restored-go batch = **27 suites / 0 failed** against both binaries.
- [x] **Advanced image operations** — real `images/build` (inline
      Dockerfile/files, tar or base64 context, buildargs/labels/target/
      nocache/pull), `images/build-from-zip` (in-tree ZIP reader, stored +
      deflate), `images/build-from-git` (daemon remote Git context),
      `images/import` (rootfs tar → `fromSrc=-`), `images/load` (multipart or
      raw docker-save archive), `images/push` (registry-auth header,
      honest daemon error offline), `images/{key}/filesystem` layer browse via
      a temporary container + archive listing, and `?download=1` streaming
      `GET /images/{key}/get` as `application/x-tar`; request body limit
      raised to 1 GiB for these uploads.
- [x] **io_uring parity fixes** — rule stop now shuts down duplicated client
      fds (`ConnFdGuard` + `shutdown(SHUT_RDWR)`) and wakes the accept loop
      with a TCP connect before joining workers (fixes accept-cancellation leak
      on reload/delete); uring `textoutput` now renders `{ClientIP}`/
      `{RemoteIP}`/`{time}` per request like the Hyper path. Debug
      instrumentation removed.
- [x] **Verified counts** — `tests/e2e-docker.mjs` **106/0** (real daemon,
      disposable containers only, skips when socket absent), including the
      image-upgrade pipeline (build v1 → container → rebuild v2 → drift check →
      plan → execute → recreated container on the new image with binds/env/
      network/state preserved) and the advanced image ops; new
      `tests/ui-docker-e2e.mjs` **50/0** (Chromium live official panel:
      container edit/recreate env change, logs, processes, volume create +
      backup manager, Compose deploy from CodeMirror, and the full 镜像升级 flow
      检查更新 → 镜像升级 → 升级容器 → 确认容器更新计划 → 按此计划更新). Full Rust backend suites
      **19 suites / 4,742 assertions, 0 failed**; restored-go 27 suites
      **0 failed** against both the Rust and Go binaries; official Vue UI E2E **109/0**
      (38 route states, 18 UI flows, 53 screenshots), official UI smoke
      **35/0**, WASM UI **49/0**, root smoke **35/0** (same routes served at `/`).
- [x] **Release artifacts** — final musl raw / UPX sizes and sha256 are
      recorded in README and the bottom parity section after rebuild,
      commit/push and release asset refresh.
- [ ] Residual Docker compatibility stubs: compose backup cancel and volume
      backup cancel return idle success; `images/build-from-git` requires
      daemon Git + network; Lucky self-update (replacing its own container)
      is skipped by design; Docker node proxy/peers remain unimplemented;
      volume backup/restore helper container requires an available alpine
      image (backend prefers `alpine:3.20`, falls back to `alpine:latest`;
      the official UI's backup dialog checks for `alpine:latest`).

## Current baseline (after T0.2)

- Route inventory (T0.2): official backend **619**, frontend refs **531**,
  Rust **517**, matched **461**, wildcard fallback **35**, missing **158**
  (see `tests/parity/ROUTE_INVENTORY.md`), frontend-only refs **174**.
- Parity snapshots (T0.3/T1): **162** GET endpoints across 25 modules;
  **37 matched**, **125 diff**, **0 official errors**, **8 rust errors**;
  core module **21/21 matched** (see `tests/parity/PARITY_REPORT.md`).
- Official Vue UI smoke (T0.4): **34 passed / 0 failed** across 34 routes
  (see `tests/parity/UI_SMOKE.md`).
- Official oracle: **verified** (15/15 checks), 25 modules, frontend 372 assets.
- Rust core E2E: **345 passed / 0 failed**.
- Rust HTTP/3 E2E: **30 passed / 0 failed**.
- Rust WASM browser UI E2E: **49 passed / 0 failed** (official Vue smoke 34/0).
- Existing Rust implementations already substantial: auth challenge/openToken,
  Web Service core/proxy/HTTP3/io_uring, 26 DDNS providers, STUN, SSL
  self-signed generation, cron, terminal PTY, real Docker Engine proxy.
- Known major gaps (post-T0.2 baseline; later tickets close some items): ACME
  issuance, real FTP/WebDAV daemons, EventCenter automation engine + MessageChannels senders,
  NativePasskey/ThirdPartyAuth/LuckyID engines, IPDB download/update, IPFilter/
  IngressProtection/SecurityGroups runtime enforcement, StorageManagement,
  WOL/PortForward/WebTerminal full official shapes, and many `generic_ok`
  compatibility routes.


## Final Rust ↔ restored-go parity and release acceptance (update)

- **Behavioural parity harness**: restored-go's own 27 suites were run unmodified against the final static musl Rust binary (`dist/lucky-rs-linux-x86_64-musl.raw`) **and** against the Go release binary (`dist/lucky-restored-go-linux-amd64`): **27/27 suites rc=0, 0 failed** on both:
  core 49, cron 113, ddns 364, docker 106, eventcenter 356, ftpserver 113, g25 183, iconlib 51, ingressprotection 169, ipdb 155, ipfilter 247, logscenter 306, luckyid 134, luckypanel 269, messagechannels 147, nativepasskey 166, portforward 70, reverseproxy 194, reverseproxy_raw 26, securitygroups 175, ssl 65, storage 59, stun 69, thirdparty 194, webdav 83, webterminal 150, wol 46.
- **Rust's own 19 E2E backend suites** against the final musl raw binary: **19/19 suites rc=0, 4,742 passed, 0 failed**: core 345, ssl 161, ftpserver 136, webdav 174, iconlib 51, http3 30, ddns 414, docker 106, storage 172, misc 404, l4-wol 199, cron 195, logscenter 320, message-event 461, webterminal 174, protection 502, auth-advanced 234, ipfilter 304, webservice 360. Suites were reconciled to the restored-go contract where they conflicted (Local timezone / cron baseline removed / group error codes / AliyunPan auth_check contract / statistics thresholds + unsupported JSON 404s / PF UDP goroutine default 1024 / webterminal defaults 20,60 / SSL ACME email / ingress endpoints 31 / official Vue default at root and WASM shell at `/lucky/wasm/`). Core `tests/e2e.mjs` also passes **345/0** against the final UPX binary.
- **Docker management (25th module)**: 142 `/docker` routes + catch-all implemented against the real Engine socket; `tests/e2e-docker.mjs` **106/0** covers containers/edit-recreate/logs/stats/processes/file manager, images, networks, volumes import/export/backup/restore, Compose preflight/up/config conflict/rebuild/down/backups/restore, tasks and nodes, plus the **image upgrade pipeline** (build v1 → container → rebuild v2 → `upgrade-check-metadata` drift detection → `upgrade-plan` schema/revision → `upgrade-containers-async` → container recreated on the new image with binds/env/network/state preserved) and **advanced image ops** (build/build-from-zip/import/load/push/filesystem browse/save download). `tests/ui-docker-e2e.mjs` **50/0** drives the live official panel in Chromium (edit/recreate env through UI, logs, processes, volume create + backup manager, Compose deploy from CodeMirror, and the full 镜像升级 flow 检查更新 → 镜像升级 → 升级容器 → 确认容器更新计划 → 按此计划更新 with the real WS check). `images/build-from-git` needs daemon Git + network; `images/push` returns the daemon's honest registry error when offline; volume/compose backup cancel return idle success; Docker node proxy/peers remain unimplemented.
- **Frontend (live official build)**: `web/static/` now holds the live official frontend synced from the 16601 server: 238 JS chunks, 380 official asset files + 3 optional WASM files (383 total, including `lucky_main-BgJxAnwy.js` with DockerManagement); `web/official.html` implements the base-URL bootstrap. Official Vue UI E2E **109/0** (38/38 route states, 18 UI flows, 53 screenshots / 2.39 MiB), official UI smoke **35/0**, root-path smoke **35/0**, WASM UI E2E **49/0**.
- **Route inventory** regenerated against the live frontend JS and official repaired ELF (`/tmp/lucky.elf`, 62770 funcs): official backend routes 619, Rust route registrations 599, **619/619 official backend routes covered (0 missing)**, 155 wildcard-covered, 63 extra Rust-only routes; frontend API refs 536 (357 also in official backend, 179 frontend-only, 10 JS-only missing).
- **Parity snapshot** (`--use-fixtures`, final raw): **151/162 matched, 11 diffs, 0 official errors, 0 rust errors**. Diffs are environment/runtime state (netinterface/HWAddr, storage-capacity warmup, cron boot baseline/logs, iconlib in-memory logs, SSL random default email, ingress endpoint count 31 vs 33, message-channels queue fields, lightpanel usedBytes) plus the intentional 25-module `/api/modules/list` change (24 fixtures → 25 live incl. Docker).
- **io_uring**: verified in the main container (seccomp disabled): `LUCKY_IO_URING=1` enables monoio thread-per-core/REUSEPORT data plane, `LUCKY_IO_URING=0` falls back to Tokio/epoll. Reload/delete worker shutdown now duplicates and `shutdown(SHUT_RDWR)`s accepted client fds + wakes accept via TCP connect; io_uring `textoutput` renders `{ClientIP}`/`{RemoteIP}`/`{time}` per request. All 19 Rust suites + 27 restored-go suites pass with io_uring active.
- **Memory / startup**: final musl raw idle **29,472 kB (~28.8 MiB)** RSS (RssAnon 7,424 kB, RssFile 22,048 kB); UPX **27,632 kB (~27.0 MiB)** (RssShmem 13,992 kB); spawn-to-ready median **962 ms raw / 1,926 ms UPX**. Official ~103.4 MiB, restored-go ~29 MiB.
- **Release artifacts**: Go reconstruction **20,144,288 B** sha256 `b45e24551d2939d770a96691080d07a9d1a55a31b175fcced87f53629e93280b` (reproducible via `GO_BIN=go ./build.sh`, `-buildvcs=false`); musl raw **34,533,792 B** sha256 `d29b13215902d96f84a147e743c7d526ce12520da913f56f4aad088f656d851c`; UPX 5.3.1 `--best --lzma` **9,421,248 B** (27.28%) sha256 `0a20af6b30b39c565f998223ae5078dd6566ffa8bb49897db162b7519ef1c8c7`, `upx -t` OK.


## zword oracle diff pass (official vs Rust, 2026-12-24)

- Re-ran the 275-endpoint GET probe against the official Lucky 3.10.0 binary and the Rust binary after using the `sai2fast/zword` decompiler on the closed-source ELF (store `/workspace/zword-lucky-store`, recovered pclntab 62,770 funcs, text base 0x401000).
- Fixed confirmed oracle differences: plain 404 body is `Are you ok？\n` (text/plain; charset=utf-8) globally (14 source files); firewall unsupported routes return that plain 404; account-recovery non-POST is a plain 404 while POST stays `unavailable`; update cancel without task returns `task_changed`, update task GET adds ms `revision` + `sources`, update status returns `{"error":"","ret":0,"upgrade":null}`; firewall detect is POST-only and reports real iptables/ip6tables tool versions; eventcenter module targets is `list:[]` and host detector memory reads live `/proc/meminfo`; message-channels plan definition returns the embedded 68 events, presentation uses `configurationError: channel_message_plan_invalid`, queue-storage memory mode is minimal, native-template effective rejects missing params; SSL unknown download returns `ret:1 "no found:"`, client-auth directory shape matches; AliyunPan OAuth URL/state are raw-concatenated; client-identity public settings when absent use revision 2 + `rules:null`; cron detects a pre-existing data dir as boot baseline and uses config base `TimeZone` (default Asia/Shanghai) for schedules/log timestamps; iconlib logs `IconLibModuleStarted` once at startup; status history legacy samples convert MB strings to byte numbers and populate live values; host-processes returns `listeningPorts`/`listeningEndpoints` arrays mapped from `/proc/net/tcp{,6}` + `/proc/<pid>/fd` with the official unmatched-socket port-0 entry.
- Verification after the fixes: full 275-path probe **243 matched / 32 diffs**, all 32 differences are random tokens/keys, harness data-dir path layouts, live host CPU/memory/net/process ordering, async storage-capacity warmup, ZIP byte layout, intentional 25-module inventory (official baseline 24 without Docker), or known unimplemented process-rank history data. 19 Rust suites **19/19, 4,736/0**; 27 restored-go suites **27/27, 4,056/0** against the Rust binary; final extra checks: release raw core 345/0 + cron 195/0, qemu aarch64/armv7/riscv64 each core 49/0 + g25 183/0.
- Release artifacts refreshed and rebuilt on the remote Docker build machine (`192.168.10.183`, `owbuild` container: 16 CPU / 32 GiB) via `scripts/build-cross.sh x86_64 aarch64 armv7 riscv64`: x86_64 raw `077aa4fc…` (34,562,368 B) + UPX `7b23c73d…` (9,437,668 B, `upx -t` OK); aarch64 thin-LTO `4136eba6…` (36,239,304 B); armv7 thin-LTO `7951894e…` (37,065,660 B); riscv64 LTO-off `0b4a29d6…` (32,387,096 B); all three cross targets re-verified under qemu-user with restored-go core (49/0) + g25 (183/0); Go amd64 `b45e2455…` unchanged.
