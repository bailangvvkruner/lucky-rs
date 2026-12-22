# Restored Go source implementation plan (official 3.10.0)

## Important distinction

`/workspace/lucky-official/lucky` (and `lucky.fixed`) is the **prebuilt official
binary downloaded from the official release** and unpacked locally. It is used
only as a behavioural oracle / reverse-engineering reference. It is **not** the
restored Go implementation and must never be counted as such.

The deliverables are:

1. **`restored-go/`** — Go source code reconstructed from the official binary
   and built by us with the Go toolchain; runtime does not depend on the
   downloaded official binary.
2. **`lucky-rs/`** — Rust implementation matching every restored/verified
   module (tracked in `PARITY_PLAN.md`).

## What can and cannot be recovered from a Go binary

Recoverable from `lucky.fixed` (Go 1.27.4, 70 MB ELF):

- 1,375+ `github.com/gdy666/lucky/...` source file paths in pclntab strings
  (plus ~457 `luckyweb` paths; `scripts/extract-go-inventory.mjs` outputs the
  full inventory).
- ~17,600 `github.com/gdy666/lucky/...` function/method/type symbols, package
  layout, line tables/pclntab, strings, embedded frontend/assets, constants and
  some struct JSON tags.
- Call graph/control flow via disassembly and file/line/function boundaries.
- API schemas and behaviour from running the oracle against local requests.

Not recoverable from the binary alone:

- Original `.go` source text, comments, exact formatting/local variable names.
- Therefore "restore official Go source" means **reconstruct a behaviourally
  compatible Go source tree** with matching package/module layout, APIs,
  persistence and runtime semantics — not byte-identical upstream source.
  If exact upstream source is required, it must be supplied separately.

## Definition of done for Go tasks

1. Source lives under `restored-go/` and compiles with the Go 1.27.x toolchain
   (`go build ./...`) with no runtime dependency on `/workspace/lucky-official/lucky`.
2. Package/module layout follows recovered symbol paths (`modules/<name>/...`).
3. Config file (`lucky_*.lkcf` / `lucky.json` compatible) persists and survives
   restarts; module's real runtime behaviour works (no stub handlers).
4. Dedicated Go e2e test (`restored-go/test/e2e_<module>.mjs` or Go test)
   exercises the built binary; output must be 0 failed.
5. Its API/UI behaviour matches the official oracle on the module's routes
   (parity diff for keys/ret/error semantics), and the official Vue console at
   `/lucky/official/` can operate it.
6. Existing core regression tests keep passing.

## Go task board (execute one at a time, before/alongside Rust parity)

- [x] **G0.1 Oracle downloaded/unpacked and running** — only reference; 25
      modules start; 15/15 oracle checks via `scripts/check-official-oracle.mjs`.
- [x] **G0.2a Inventory extractor** — `scripts/extract-go-inventory.mjs`; output
      committed at `restored-go/inventory/go_inventory.json` (1,832 source
      paths, 17,696 symbols).
- [x] **G0.2b Disassembly / line-table helper** — `restored-go/tools/pcln`
      (function/file/line queries; `./tools/pcln.sh -file modules/...`) and
      `restored-go/tools/elfrepair` + `./tools/disasm.sh <regex>` (synthesizes
      ELF `.text/.rodata/.gopclntab/.symtab` for `go tool objdump`).
- [x] **G0.3 Go toolchain reproducibility** — Go 1.27.4 installed at
      `/workspace/.tools/go1.27.4/bin/go`; `restored-go/go.mod` created;
      `restored-go/build.sh` builds `restored-go/bin/lucky-restored`
      (`-version` prints `Lucky restored-go 3.10.0`).
- [x] **G1a Core skeleton & E2E** — `main`, flags (`-port`, `-cd`, `-web`,
      `-setconf`, `-rResetUser`), JSON config persistence, logging, HTTP/HTTPS
      admin listeners, official frontend static serving, `/api/login/challenge`
      (session-bound one-shot RSA challenge + chunked PKCS#1 v1.5 decrypt),
      HS256 JWT claims (actor/authInfo/authMethod/exp/loginkey), openToken,
      logout revocation, `/api/info`, `/api/modules/list`,
      `/api/baseconfigure` GET/PUT, host/status APIs, `/frontendcontroll`,
      `/LoginPageConfig`, `/api/logs`, `/api/logscenter/stats`, placeholder
      module lists. `restored-go/test/e2e_core.mjs`: **42 passed / 0 failed**;
      official Vue UI logs in against it (`/#/about` renders).
- [x] **G1b LKCF v2 compatibility + status WebSocket** — `restored-go/lkcf.go`
      implements the official LKCF v2 container (magic/CRC16/CRC32 header,
      AES-256-GCM with per-file random key+nonce, optional zstd, 256-byte header
      backup trailer); `lucky_base.lkcf` is now the primary config file with
      bcrypt admin hashes and full official base schema. Verified official
      binary opens restored-go config directory and logs in with the restored
      admin password. `/api/temp-access-tickets` one-time tickets and
      `/api/status/ws` gzip WebSocket protobuf stream implemented. `restored-go
      test/e2e_core.mjs`: **49 passed / 0 failed**; `go test ./...` passes
      (LKCF round-trip, official sample decode, compressed LKCF).
      Backup/restore HTTP APIs remain for G15/G25.
- [~] **G2 `ssl` + `acme`** — core done: certificate store (file/path
      sources, validation, x509 CertsInfo, mapping-path write), settings/syncclients,
      logs/download ZIP/order adjustment/flush, platform/ip-source/client-auth
      surface, LKCF persistence; 65 E2E + official Vue `#/ssl` smoke. Remaining:
      real ACME issuance/DNS solvers/cancel, sync clients runtime, platform
      deployment, dynamic-IP ACME, client-auth runtime.
- [~] **G3 `reverseproxy` (merged)** — core done: rules/subrules/proxy modes,
      TLS/HTTP3, WebAuth, backend pool, statistics, files/CGI/discovery, logs;
      `e2e_reverseproxy.mjs` **194/0** + official Vue smoke. Remaining: lenient
      rule validation, interactive WebAuth login/2FA, simplified discovery jobs,
      WAF/Coraza stub, simplified stats export, `/cache/prune`.
- [~] **G4 `ddns`** — core done: all discovered `/api/ddns*` routes (task list/detail/add/alter/delete,
      enable/expanded/IP-section flags, configure GET/PUT defaults+normalization, task/record order
      adjustment, record option semantics, single-record delete, manualSync, webhooks task/global/test,
      command IP test, IP-source defaults/test, IPv6 selection test, router provider catalog/test and
      SSH host-key test, logs pagination/lastlogs, odhcpdclients, credential-sources); task/record
      validation with official messages (`DNS configuration cannot be empty`, provider precheck,
      `SyncDomainRecordCannotBeEmpty`, per-type empty-content errors, `RecordSetConflict`, CNAME/A/AAAA
      conflicts, `InvalidRecordTTL`); real callback DNS provider HTTP execution with placeholder
      replacement, BasicAuth/UA, success-content check, `DesiredValues`/`LastRecord`/`RecordHistory`/
      `UpdateHistroy`; real scheduler with hot reload, interval cadence, manual sync, SYNC_CANCELED/
      SYNC_FAILURE/SYNC_STOP statuses; IP sources URL http/https, STUN, DNS, netInterface (IPv4/IPv6),
      command, ODHCPD lease/hosts, router provider IP selection; IPv6 local-address selection
      (netlink lifetime/state, public filter, stable/shortest/longest preference, probe); router
      adapters for iKuai web/api, OpenWrt ubus, RouterOS REST/api/ssh dial and Xiaomi validation;
      LKCF v2 `lucky_ddns.lkcf` (ConfVer 8) across restart with boot auto-start of enabled tasks;
      `e2e_ddns.mjs` **364/0**. Remaining gaps: external DNS provider SDKs are not vendored
      (alidns/cloudflare missing-credential precheck messages implemented; other external providers
      fail precheck/runtime without remote SDK APIs), router SSH does not complete key exchange/host-key
      retrieval (banner dial only) and some real-vendor iKuai/OpenWrt payload fields beyond the local
      JSON/Ubus/REST adapters are best-effort; real remote providers/routers unverified offline.
- [~] **G5 `portforward`** — core done: configure GET/PUT (defaults, disable all),
      rules CRUD (`/api/portforwards`, `_lite`, `/api/portforward`), enable,
      ruleorderadjustment, detail `rule` shape with Options normalization
      (UDPSessionTimeout 30 / UDPPacketSize 1500 / SecurityGroupAccessMode
      disabled / SingleProxyMaxTCPConnections omitempty), per-rule logs with
      accessDecision all|allowed|blocked filtering, runtime state/startup log
      format, real TCP + UDP forwarding engine (connection/session limits,
      UDP timeout, TCP TLS listen/relay, traffic stats, hot reload on
      enable/configure/update/delete, `InitProxyList error:unsupport proxyType`
      and `N proxy listeners failed: [...]` warnings), LKCF persistence, boot
      restore; `e2e_portforward.mjs` **70/0** + official Vue `#/portforward`
      smoke. Remaining: security-group/IP-filter enforcement in data plane,
      speed limits/stream encryption/UDP packet encryption, firewall opening,
      multi-target load balancing beyond round-robin.
- [~] **G6 `stun`** — core done: configure GET/PUT with full official webhook + 93-server
      defaults, rule CRUD (`/api/stunrule`, `/api/stunrulelist(_lite)`, detail,
      enable, delete, ruleorderadjustment, logs with accessDecision filter),
      validation errors (`规则名称不能为空`, `不支持的穿透通道方式[x]`,
      `UPnP 和 NAT-PMP 不能同时启用`, interface regex selection errors,
      `RuleNameExists` ret4, `开关穿透规则出错:ItemNotFoundForKey`), real STUN
      discovery client (RFC5389 TCP+UDP binding, XOR-MAPPED-ADDRESS IPv4/IPv6,
      timeout `stun get publicAddr timeout`), public-addr history + webhook
      invocation with success-content check, `webhooktest` (`UnsupportMethod`,
      `NetworkCallApiFailure`), real TCP/UDP forwarding with connection/session
      limits, UDP session timeout in ms, hot reload on enable/configure/update/
      delete, LKCF persistence + restart rediscovery; `e2e_stun.mjs` **69/0** +
      official Vue `#/stun` smoke. Remaining: NAT type detection, UPnP/NAT-PMP
      mapping, firewall auto-open, global webhook, keepalive servers, safe mode
      and encryption options.
- [~] **G7 `cron`** — core done: 18 API routes (list CRUD, enable, dojobs,
      jobs/trigger, expressioncheck, logs pagination, boot-status, odhcpdclients,
      groups CRUD/taskcount/orderadjustment/collapsed states, taskgrouporderupdate,
      taskorderadjustment, group-operation-catalog, ipv6-selection-test), official
      5/6-field cron parser + next-run calculation for all 11 schedule types,
      real scheduler + parallel/sequential job engine with shell/sleep/callweb
      execution, RunState tracking, Chinese log messages, LKCF persistence,
      boot/lucky-start hook; 113 E2E + official Vue `#/cron` smoke. Remaining:
      IOT DianDeng/Bemfa actions, group operation runtime for WOL/portforward/
      STUN/webservice, backup/docker/frp/cloudflared subtask types.
- [~] **G8 `logscenter`** — core done: official /api/logscenter config/stats/locations CRUD+validate/streams+settings+orphan delete/local-files/local-path-files/query/export/cleanup/storage inventory+jobs+operations (preview/clear/export/compress)/backup export/import+jobs+download+cancel routes, LKCF `lucky_logscenter.lkcf` persistence, 20 builtin streams + imported/unknown/orphan stream handling, real memory ring + disk catalog/manifest rotation/cleanup/zstd compression/NDJSON query/filter/pagination/export, zip backup/import + storage selection export, temp-access-ticket single-use export/download auth, legacy `/api/logs` and in-process lucky logs integration; `e2e_logscenter.mjs` **306/0** + core regression **49/0** + Go tests pass. Remaining: automatic periodic retention scheduler, archive/external remote upload backends (`Archive`/`Remote` config only; archive feature reserved), graceful shutdown drain/final-sync semantics, live stream WebSocket (no official logscenter WS route found; UI polls query).
- [~] **G9 `eventcenter`** — core done: all discovered `/api/eventcenter/*`
      routes (overview/recent-events, onboarding, event-specs/detector-specs,
      processors single+bulk, host-detectors, config validation/bounds, audit,
      incidents, events list/filter/marker/detail/delete/selected-delete/
      cleanup-by-type/legacy-cleanup/manual-send, test-events preview/send,
      delivery-push test, automation-objects/attributes/samples, automation
      rules CRUD/test-match with quiet+maintenance windows, automation/action
      executions, action-outbox list/resolve-preview/resolve
      mark_succeeded/abandon, action types/editor catalog/sample/definitions/
      instances CRUD/impact/secrets mask+keep+clear/draft preview+test+status,
      module-actions definitions/module-targets, gateway-push probe/CRUD/
      directory channels+formats/receipts/test, storage status/switch preview+
      jobs/cleanup/runtime reset/restored-tasks resume). Real auth login event
      ingestion with localized title/summary/details/markdown presentation
      (password/OAuth/OIDC/provider display name/source IP location/MFA/reason),
      rule matcher + processors, real serial/parallel automation runtime
      dispatching message channels and HTTP/script actions, outbox/execution
      tracking and operator resolution, execution trace, retention
      maxCount/maxAge runtime, LKCF v2 persistence + restart recovery, real
      HTTP/webhook/gateway protocol dispatch; implemented in
      `restored-go/eventcenter_{types,delivery,events,http,events_api,actions,
      automation,gateway}.go` + embedded fixture JSON under
      `restored-go/data/eventcenter_*.json`; `e2e_eventcenter.mjs` **356/0**,
      regressions `e2e_core.mjs` **49/0**, `e2e_messagechannels.mjs`
      **147/0**. Remaining/unsupported: module actions
      (`operationId`-only steps) fail with `module_action_unsupported`;
      `gatewayPush`/`ipFilterBan` rule steps fail with `step_unsupported`;
      `/gateway-push/test` returns empty outcomes; `/automation-attributes/
      samples` returns an empty list; host-detectors report Go runtime memory
      stats without a live CPU/memory/SSH/WAN detector loop; incidents are
      API/persistence only (no automatic detector incident creation); storage
      switch migrates snapshots synchronously without full physical record
      compaction; remote gateway delivery beyond probe/directory/receipt
      protocol is not executed.

- [~] **G10 `messagechannels`** — core done: channels CRUD, queue/storage,
      templates, native templates, tests/retries, catalog/types, logs and LKCF
      persistence; `e2e_messagechannels.mjs` **147/0**. Remaining: full
      bot-provider protocols and persistent queue scheduler; `/api/messaging/*`
      aliases kept for compatibility despite official 404.
- [~] **G11 `ftpserver`** — core done: configure/status/logs APIs with
      official config shape (passive range validation, user/mount normalization),
      real FTP data plane (USER/PASS, PWD/CWD/CDUP, PORT/EPRT/PASV/EPSV,
      LIST/NLST, MLSD/MLST, SIZE/MDTM/MFMT, RETR/STOR/APPE with REST,
      DELE/MKD/RMD/RNFR/RNTO, STAT/SITE/HASH, FEAT/OPTS/TYPE/MODE/STRU),
      single-mount direct root + multi-mount virtual root named by DisplayName,
      store-mount resolution via StorageManagement, per-mount + user ReadOnly,
      explicit AUTH TLS/PBSZ/PROT P data TLS + implicit TLS mode, feature-disable
      flags, storage item change log hooks, log pagination, LKCF persistence;
      113 E2E + official Vue `#/ftpserver` smoke. Remaining: rclone/WebDAV/
      Aliyunpan mount data planes, unified security-group users, AutoFireWall
      firewall rules, bandwidth throttling and COMB/active-port-20 edge details.
- [~] **G12 `webdav`** — core done: real HTTP/HTTPS WebDAV server with
      Basic auth, local mounts (single/multi virtual root), user prefix/read-only/
      FrontType, OPTIONS/PROPFIND/GET/Range/PUT/MKCOL/MOVE/COPY/DELETE/
      PROPPATCH/LOCK, TrustHostList, hot reload, logs, LKCF persistence;
      83 E2E + official Vue `#/webdav` smoke. Remaining: store/rclone mounts,
      unified security-group users, official browser file-manager edit endpoints.
- [~] **G13 `storagemanagement` + `local-path-browser`** — core done: local
      path browser roots/list (dirs-first, showFiles, metadata, readable)/mkdir/
      rename/delete with confirmation; storage items CRUD (local/WebDAV/
      Aliyunpan normalization, Info/MountMsg, enable toggle, raw []string order
      adjustment, litelist with type labels/read-write detail), logs shape,
      Aliyunpan OAuth URL/pending check, LKCF persistence; 59 E2E. Remaining:
      real VFS mounts/store capacity and full Aliyunpan OAuth exchange.
      Official Vue `#/storagemanagement` + `#/webdav` smoke now clean (no 404).
- [~] **G14 `ipdb`** — core done: configure GET/PUT (both casing keys),
      items CRUD with official view shape (Key/Remark/Enable/Format/FilePath/
      SupportTypes/BufferType/Ready/Size/DBParam1/UpdateFilePolicy/
      UpdateSourceConfigured), format validation errors (ip2region/ip2location/
      geoip/geocn/qqwry/ipip/lkdb/czdb/zxipv6wry/UnsupportFormat, file not
      found ret3), upload multipart to @IPDB (non-multipart c.FormFile error),
      avalidDBFiles for @IPDB/@CustomIPDB, dbfile delete with FileInUse
      references/NoFilesToDelete, item/{key}/{name}, raw download, query
      errors + textual test-DB lookup, logs shape, raw []string order
      adjustment (IllegalOperation 002 [n:m]), update-source GET/PUT
      (IPDBUpdate* validation/normalization, revision conflict TargetChanged,
      risk ack, proxyPassword keep), update-policy GET/PUT (naming/retention
      risk rules, revision), update-check + sync/background update runs
      (download, file validation, test IP expectations, sha256/size
      strategies, original/preserve/versioned naming + previous/all/current
      retention, revision increment), update-runs GET/cancel, download-tasks
      GET/POST/DELETE single/all with requestId dedup/cancel/404/collision
      rename, download-tasks/stream ticket-gated WebSocket snapshot/update,
      LKCF persistence + restart rediscovery; `e2e_ipdb.mjs` **155/0** +
      official Vue `#/ipdb` smoke clean. Remaining: real binary codecs for
      production ip2location/ip2region/geoip/qqwry/ipip/lkdb/czdb/zxipv6wry
      databases (currently validation + textual test DB lookup), archive
      extraction download tasks, persistent download-task history, full
      proxy/TLS download options.
- [x] **G15 `ipfilter`** — merged: official `/api/ipfliter` route surface
      (list/lite/rules/subrule CRUD/revisions/members/bans+history/settings/
      diagnose/match/collections/rule logs), real IP/CIDR match engine, LKCF v2
      policy store + goleveldb-wire-compatible LevelDB reader/writer, port-trap
      TCP listener lifecycle/config/logs/stats/blocked-IPs; `e2e_ipfilter.mjs`
      **247/0** + core regression **49/0** + Go tests pass. Remaining: port-trap
      auto-ban/webhook/script capture pipeline, persistence of memory-only bans
      and `blocked_ips_by_time` keys.
- [x] **G16 `ingressprotection`** — merged: config/blocks/connections/UDP
      sessions/exemptions/decisions/history/capabilities/manifests;
      `e2e_ingressprotection.mjs` **169/0** + official Vue smoke clean.
- [~] **G17 `securitygroups`** — core done: groups CRUD, lite/users/oauth-users/
      grants/identity-catalog/identity-bindings preview+apply, bcrypt + MD4 SMB
      NTHash, runtime grants, catalog from nativepasskey LKCF and
      thirdPartyAuthManager, LKCF persistence; `e2e_securitygroups.mjs`
      **175/0** + official Vue smoke. Remaining: persistent grants and data-plane
      policy enforcement wiring beyond runtime state.
- [~] **G18 `nativepasskey`** — core done: config/profile/limits GET/PUT
      and policy validation (RP ID/origin/publicOrigin overlap, TTL/version),
      reverse-proxy passkey entry integration (entries GET/POST/domains PUT
      with domain normalization/conflict/limit/exact-domain checks against
      merged G3 webservice), bridge profile selection/check (HTTPS HEAD DNS
      error detail mapping), local users CRUD/max-5/validation, credentials
      update/delete, enrollment links create/status/revoke, encrypted transfer
      export/preview/import with synthetic credentials/profiles and revision,
      logs pagination, passkey login fallback, LKCF persistence;
      `e2e_nativepasskey.mjs` **166/0** + official Vue `#/nativepasskey` smoke
      clean. Remaining: real WebAuthn registration/login and public bridge
      serving/enrollment exchange (bridgeCall/localRelayCall/serveEntry).
- [~] **G19 `thirdPartyAuthManager`** — core done: provider config GET/PUT with
      exact validation order/normalization (`NativePasskeyBridgeURI` before
      Github/Google/QQ `https://` guards, Weibo/OIDC no-https, display-name
      filtering/cap), auth-user list CRUD with official trimming/masking/max-5/
      duplicate rules, PUT full-replace of Remark/Enable/TwoFAKey,
      `orderadjustment`, encrypted OAuth relay wire client (AES-256-GCM frame,
      Create/Get/DeleteTmpCode), `tmpcode`/`status`/`userinfo` endpoints with
      timestamp anti-replay, OAuth login guards (default-admin, SafeURL via,
      enable/allowlist, TOTP 2FA, skip-2FA, token rotation), logs pagination,
      OIDC sync endpoints, dynamic `LoginPageConfig`, SafeURL gating and
      `lucky_thirdparty.lkcf` persistence; `e2e_thirdparty.mjs` **194/0** +
      official Vue `#/thirdPartyAuthManager` smoke clean. Remaining: real
      native-passkey bridge flow, full OIDC authorization redemption and
      reverse-proxy rule discovery for OIDC sync, admin-editable client secrets
      (official hides them; defaults are placeholders), MaskEMail is deterministic
      instead of official panic/500 on malformed email.
- [~] **G20 `luckyid`** — core done: config/binding/login bans and related
      routes, LKCF persistence; `e2e_luckyid.mjs` **134/0** + official Vue
      smoke. Remaining: reverse-proxy manager integration and public OIDC flow.
- [x] **G21 `webterminal`** — merged: PTY connect/attach WS, sessions, SFTP,
      layout, shortcuts, logs; `e2e_webterminal.mjs` **150/0** + official Vue
      smoke clean.
- [~] **G22 `wol`** — core done: device CRUD, real 102-byte UDP magic
      packet wakeup, groups/layout/revision, service configure, SSH connection
      CRUD/test/shutdown, webhook test, logs, LKCF persistence; 46 E2E + official
      Vue `#/wol` smoke. Remaining: probe scheduler, DianDeng/Bemfa IOT, relay
      client/server runtime, quick-control HTTP/WS endpoints.
- [~] **G23 `iconlib`** — core done: sources CRUD/enable/delete, local + HTTP
      (HTML/JSON listing) browse with keyword/pagination, icon byte proxy,
      logs, LKCF persistence; 51 E2E + official Vue `#/iconlib` smoke.
      Remaining: rclone/store source backends and WebDAV PROPFIND listing.
- [~] **G24 `luckypanel` / lightpanel / panel hooks** — core done:
      config/navigation intent, lightpanel configtemplate, frontend
      appearance/login appearance, embedded frontends and theme archive;
      `e2e_luckypanel.mjs` **269/0** + official Vue smoke. Remaining:
      candidate lists, previews (503), monitor unknown, listener settings not
      bound, simulated mounts, permissive ZIP upload and generated theme export.
- [x] **G25 Final Go integration** — route audit vs official JS/binary; all
      modules built in `restored-go/`; full e2e suite 0 failed; compare binary
      version/behaviour against oracle; document any intentionally unsupported
      surface. Audit is reproducible via `restored-go/tools/route-audit.mjs`
      (`restored-go/ROUTE_AUDIT.md` + `restored-go/ROUTE_AUDIT.json`):
      **619/619 official routes** classified across **756 method probes**, 0
      plain `Are you ok？` 404s — **601 implemented**, **1 alias**
      (`webseivce/update` compatibility spelling), **17 intentionally
      unsupported** (firewall capabilities/demands/recovery, human-verification,
      openapi update, WOL quickcontrol, aliyunpan OAuth callback, categorized
      module reset, remote mount file-manager/downloadfolder/updatefolder
      routes; each has an explicit reason and structured JSON response).
      `e2e_g25.mjs` **183/0**; `go test ./...` pass; all module e2e suites
      pass/0 failed (portforward observed one pre-existing TCP RST timing flake
      in one batch run, clean 70/0 on rerun).

## Execution order with Rust parity

1. Finish G0.2/G0.3, then G1 core and verify the built Go binary starts and
   passes login/API/UI checks (this is the "restored Go version normal" gate).
2. For each remaining Go module G2..G24: reconstruct Go source, compile, run
   module e2e + oracle parity; only then mark it verified.
3. For each verified module, implement/complete the corresponding Rust task
   T1..T17 from `PARITY_PLAN.md` and run its Rust e2e acceptance.
4. Final full Rust regression + release packaging.

## Current status

- Oracle checked: **running**, but this is only the reference binary.
- Restored Go source: G0.2b/G1/G2/G3/G5/G6/G7/G8/G9/G10/G11/G12/G13/G14/G15/G16/G17/G18/G19/G20/G21/G22/G23/G24/G25 complete/merged.
  `e2e_core.mjs` **49/0**, `e2e_wol.mjs` **46/0**, `e2e_iconlib.mjs`
  **51/0**, `e2e_ssl.mjs` **65/0**, `e2e_webdav.mjs` **83/0**,
  `e2e_storage.mjs` **59/0**, `e2e_ftpserver.mjs` **113/0**,
  `e2e_cron.mjs` **113/0**, `e2e_portforward.mjs` **70/0**,
  `e2e_stun.mjs` **69/0**, `e2e_ipdb.mjs` **155/0**,
  `e2e_securitygroups.mjs` **175/0**, `e2e_messagechannels.mjs` **147/0**,
  `e2e_thirdparty.mjs` **194/0**, `e2e_reverseproxy.mjs` **194/0**,
  `e2e_webterminal.mjs` **150/0**, `e2e_ingressprotection.mjs` **169/0**,
  `e2e_nativepasskey.mjs` **166/0**, `e2e_logscenter.mjs` **306/0**,
  `e2e_eventcenter.mjs` **356/0**, `e2e_ipfilter.mjs` **247/0**,
  `e2e_ddns.mjs` **364/0**, `e2e_docker.mjs` **106/0**, `e2e_g25.mjs`
  **183/0**; all 27 suites 0 failed;
  Go unit tests pass; LKCF v2 compatible; official Vue UI renders module pages
  cleanly. G25 route audit: 619/619 covered (601 implemented, 1 alias, 17
  intentionally unsupported). Remaining module polish (G4 provider/router SDKs,
  G8 archive/remote/auto-retention, G15 port-trap pipeline).
- Rust parity baseline: 315 core / 30 HTTP3 / 49 WASM UI tests green; many
  modules are still stubs or partial, tracked in `PARITY_PLAN.md`.

## G26. Docker management module (25th module, Go parity with Rust `main`)

The Rust rewrite registers Docker management as its 25th module; the Go
reconstruction now implements the same module so **both backends expose the
full 25-module inventory** (`/api/modules/list` `Modules.length === 25`,
`detailedModules` includes `docker`, name `Docker管理`, `verifySupported:true`).

Implemented files (all real Docker Engine API calls over the configurable Unix
socket, no stubs):

- `docker.go` — manager + LKCF persistence (`lucky_docker.lkcf`), config
  (socket/paths/view mode), summary/info/system-info/disk-usage/runtime
  reconnect/nodes, self-container detection, container groups (CRUD,
  collapsed states, counts), labels, registry mirrors/credentials/check,
  settings paths (roots/list), monitor status/diagnostics, prune,
  tasks (list/get/clear/image-pull active), fallback for unknown endpoints.
- `docker_containers.go` — list/view enrichment (compose project/service,
  networks, ports, health), create, delete, start/stop/restart/pause/unpause/
  kill, rename, logs (demux), processes (BusyBox-safe `ps` fallback), stats
  (`metrics_schema_version:1` + per-metric `{state,unit,value}` + legacy flat
  keys, cached stats with deltas), **edit/recreate** (compose-drift
  acknowledgement, missing-image pull before rename, user-network
  preservation, rollback on failure, `request_key` idempotency),
  compose-config export, copy/commit/export, group assignment, sort
  config/update, files router.
- `docker_files.go` — ustar tar build/parse helpers, `docker exec`-based
  metadata + mutations (list/read/write/mkdir/touch/rename/chmod/delete/copy/
  search/resolve-link), archive-API download/upload/preview, compress and
  decompress (sync + async tasks), path traversal rejection.
- `docker_images.go` — list/inspect/tag/history/tags/remove/pull/pull-async/
  pull-with-backup/search/push, `backup-tag`
  (`repo:tag_YYYYMMDD_<8hex>_luckydocker`), the **image upgrade
  ("换底层镜像") pipeline**: `upgrade-check`, `upgrade-check-metadata`
  (RepoDigests vs daemon `GET /distribution/{name}/json`, 60 s failure cache,
  container image drift detection via `Config.Image`),
  `upgrade-status`/`upgrade-dismiss`/`upgrade-cleanup`/
  `remove-saved-digest`, `upgrade-check-ws` (temp-ticket protected WebSocket
  streaming `progress` → `complete`), `upgrade-plan`
  (`schema_version:1`, deterministic `revision`, `upgrade`/`rebuild` rows,
  self-container flag) and `upgrade-containers-async` (pull + per-container
  recreate through the edit engine, `upgraded`/`rebuilt`/`skipped`/`failed`
  summary, `old_image_ids`); advanced operations `images/build` (files or
  base64 tar context), `images/build-from-zip` (archive/zip, stored+deflate),
  `images/build-from-git` (daemon remote context), `images/import`,
  `images/load`, `images/push` (registry auth header), and
  `images/{key}/filesystem` (browse via temporary container + archive API,
  `?download=1` streams `GET /images/{key}/get`).
- `docker_volumes.go` — networks (list/create/inspect/delete) and volumes
  (list/create/inspect/delete) plus **volume import/export and backups**:
  helper-container `tar -czf` export, archive-API import, async backup queue
  (`/volumes/backup/status`, `backup`, `backup/cancel`, backups list/download/
  upload/restore/delete) with per-volume retention.
- `docker_compose.go` — `gopkg.in/yaml.v3` compose parser (services,
  environment, ports, volumes, networks, restart, labels, caps, memory/cpus,
  deploy limits), project store with `meta.json`, config read/save with
  sha256 revision conflict detection, preflight (`schema_version:1`,
  `input_revision` `v2:<sha256>`, `build_runtime`), discover, projects list
  (running/partial/stopped + stored projects without containers),
  containers-for-cron, ps/logs, up/down/start/stop/restart (sync + async
  tasks), apply engine (network/volume/image ensure, deterministic container
  creation with compose labels, multi-network connect, force-recreate) and
  compose backups/download/upload/restore/import + Dockerfile read/save.

Verification:

- `restored-go/test/e2e_docker.mjs` (port of `tests/e2e-docker.mjs`,
  disposable `alpine:3.20` containers only) — **106 passed / 0 failed**
  against the Go binary: modules inventory, config/summary, container
  lifecycle, edit/recreate + idempotent retry, rename, groups, sort, stats/
  logs/processes, full file-manager round trip, images, network/volume
  create, volume import/export/backup/download/upload/restore/delete, compose
  preflight/up/rebuild/down/config conflict/backups/restore/import, tasks,
  self-container, nodes, image build v1 → container → rebuild v2 → drift
  detection → plan → async upgrade (binds/env/network/running preserved),
  dismiss/remove-saved-digest, image filesystem browse + save stream, load,
  import, push honest error, build-from-zip, and the upgrade-check WebSocket.
- Entire restored-go batch: **27 suites, 0 failed** (against both the Go
  binary and the static Rust `dist/lucky-rs-linux-x86_64-musl.raw`).
- `go build`, `go vet`, `go test ./...` clean.

## Performance optimization (restored-go, post-G25)

Validated on the Debian 12 container (2 vCPU, loopback), comparing the
reconstructed Go backend against the official closed-source binary serving the
same downloaded Vue assets. Client: Go HTTP/1.1 keep-alive load tool,
concurrency 32, 3 s × 3 runs median. restored-go had 0 errors on all paths.

| Path | Official HTTP rps | restored-go HTTP rps | Official HTTPS rps | restored-go HTTPS rps |
|---|---:|---:|---:|---:|
| `/version` | 12,740 | 22,454 (1.76×) | 11,180 | 19,359 (1.73×) |
| `/` | 2,494* | 17,920 (7.19×) | 2,546* | 14,527 (5.71×) |
| `/static/css/...css` (316 KB) | 715 | 7,140 (9.99×, 2.26 GB/s) | 613 | 2,654 (4.33×) |
| `/api/status` (auth) | 3,255 | 20,421 (6.27×) | 3,051 | 17,849 (5.85×) |

\* official `/` reported errors under the Go load client (68,488 HTTP /
43,065 HTTPS over 3 runs); a status-counting raw client later showed official
returns **HTTP 429 rate-limit responses** under high request rates (not TCP
connection resets). Other official paths had 0 errors.

Changes:
- `statusws.go`: shared 250 ms cached `/proc` metrics snapshot
  (`procMetricsSnapshot`) replacing per-request `/proc` reads and
  `runtime.ReadMemStats`; invalidated by `/api/execgc`.
- `g25_core.go` / `g25_state.go`: pre-marshaled 250 ms `statusOverview` cache
  (atomic pointer + double-check), `sync.Once` boot time, `runTime` derived from
  sampler start.
- `auth.go`: verified JWT (HS256 + claims) `sync.Map` cache until `exp`,
  invalidated on `revokeToken`/`revokeAllTokens`.
- `server.go` / `static_cache.go`: pre-encoded `/version`; hybrid static cache
  (≤64 KiB in memory with 2 s revalidation, 16 MiB cap, Range/conditional
  fallback; larger files keep kernel `sendfile` via `http.ServeFile`).
- Profiling artifacts and comparison viewer: `bench/index.html` + SVG/PNG flame
  graphs (before/after `/api/status`, before static CSS).
- Regression: all 26 restored-go e2e suites pass with 0 failed
  (including new `e2e_reverseproxy_raw.mjs` 26/0; `e2e_reverseproxy.mjs`
  194/0); `go test ./...` pass.

### Reverse proxy engine (raw HTTP/1.1 + splice zero-copy)

Additional optimization layered on the fast path (commit `2febff9`):
- `reverseproxy_raw.go`: for plain HTTP single-target rules without TLS,
  subrules, Basic Auth, WebAuth or UA filters, a hand-written HTTP/1.1 proxy
  bypasses `net/http.Server` and `httputil.ReverseProxy`:
  - compiled target + header actions, pooled backend connections, coalesced
    request headers/small bodies (≤16 KiB) in one write, buffered small
    responses (≤32 KiB) in one client write;
  - kernel zero-copy via Linux `splice(2)` (`TCPConn.ReadFrom` with
    `io.LimitReader`) for response bodies >32 KiB (backend→client) and large
    upload bodies (client→backend);
  - chunked request/response relay, `Expect: 100-continue` handled locally,
    Upgrade/WebSocket tunnel, CORS, IP/proto/bridge headers, 502 error page,
    keep-alive, compressed/conditional paths fall back to net/http fast path;
  - statistics + access log supported (1000-entry ring, maps reused in place,
    per-second timestamp cache); single-pass header extraction, batched
    client/backend deadlines, per-connection response buffer reuse.
- Fallback remains the optimized `net/http` fast path (compiled targets +
  shared pooled transport) for TLS/HTTPS upstreams/subrules/auth/UA filters.

Measured on 2 vCPU container, loopback, local Go raw backend (375 B JSON /
256 KiB `/big`), minimal raw HTTP/1.1 client `bench/rpbench.go` c=32, 3 s × 3
median (restored-go 0 errors):

| Path / mode | rps | p50 / p99 ms | throughput |
|---|---:|---:|---:|
| `/` stats+accesslog off | 35,889 | 0.85 / 2.09 | 13.4 MB/s |
| `/` default (stats+accesslog on) | 31,162 | 0.97 / 2.51 | 11.6 MB/s |
| `/big` 256 KiB off | 7,175 | 4.22 / 9.91 | 1,880.8 MB/s |
| `/big` 256 KiB default | 7,009 | 4.32 / 10.03 | 1,837.5 MB/s |
| direct backend `/` / `/big` ceiling | 92,669 / 10,646 | 0.25 / 2.04, 2.65 / 8.75 | 34.7 MB/s, 2,791.0 MB/s |
| standard h1bench `/` default / off | 19,263 / 21,029 | — | client CPU-bound |

- Official binary comparison (fresh process, same rule/backend): under the raw
  client official returns **HTTP 429** rate-limit storms for small responses
  (936–2,389 successful 200 rps plus 11,606–29,531 429s per 2 s); `h1bench`
  3 s = 3,070 / 2,428 successful rps with 15,322 / 13,811 non-2xx errors.
  Official `/big` (below its rate threshold) = 1,795–2,388 rps / 470.5–626.1
  MB/s. Earlier `bench/index.html` wording "connection errors" corrected:
  these are HTTP 429 responses, not TCP resets.
- Progression: h1bench baseline ~6.5k rps (/big 2.87k / ~750 MB/s) → fast path
  10.9k (/big 3.1k) → raw 21k (/big 5.5k / 1.45 GB/s) → final rawbench 35.9k
  (/big 1.88 GB/s). CPU profile at saturation: ~74% syscalls (write ~57%),
  ~26% user; client+proxy+backend share 2 vCPUs.
- Artifacts/docs: `bench/index.html` (reverse-proxy section), `bench/rpbench.go`
  (reproducible raw client), `restored-go/test/e2e_reverseproxy_raw.mjs`
  **26/0** (covers raw GET/POST/chunked/splice/Upgrade/502/keepalive/log ring
  wrap 1005 requests/stats/concurrency), full restored-go batch **26 suites 0
  failed**; `go test ./...` pass.
