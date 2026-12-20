# Restored Go Route Audit

Generated deterministically by `restored-go/tools/route-audit.mjs` from
`tests/parity/route_inventory.json` (`routes.officialBackend`).

- Official routes: **619**
- Official method entries probed: **756**
- Handled (no plain `Are you ok？` 404): **619/619**
- Implemented: **601**, Alias: **1**, Intentionally unsupported: **17**

Classification meanings:
- **implemented** — restored-go serves the route with an official-compatible JSON/binary/WebSocket contract (some network/supervisor work is explicitly delegated or unavailable, as noted in the reason).
- **alias** — compatibility route mapping to another official path/contract.
- **intentionally unsupported** — explicit non-plain-404 JSON contract or official backend unsupported behavior; reason documents why.

## Summary by first path segment

| Prefix | Routes |
|---|---:|
| `/2fa` | 1 |
| `/about-content` | 1 |
| `/account-recovery` | 3 |
| `/backgrounds` | 2 |
| `/baseconfigure` | 2 |
| `/clientidentity` | 2 |
| `/configure` | 1 |
| `/cron` | 18 |
| `/ddns` | 23 |
| `/ddnstasklist` | 1 |
| `/eventcenter` | 58 |
| `/execgc` | 1 |
| `/firewall` | 7 |
| `/frontend-preferences` | 2 |
| `/ftpserver` | 5 |
| `/getfilebase64` | 1 |
| `/global-variables` | 1 |
| `/iconlib` | 6 |
| `/info` | 1 |
| `/ingress-protection` | 16 |
| `/ip-allowlist` | 2 |
| `/ipdb` | 21 |
| `/ipfliter` | 41 |
| `/ipregtest` | 1 |
| `/local-path-browser` | 5 |
| `/login` | 4 |
| `/loginappearance` | 1 |
| `/logout` | 1 |
| `/logs` | 1 |
| `/logscenter` | 20 |
| `/lucky` | 1 |
| `/luckyid` | 12 |
| `/message-channels` | 44 |
| `/modules` | 11 |
| `/natdetect` | 1 |
| `/nativepasskey` | 15 |
| `/netinterfaces` | 1 |
| `/ntp` | 1 |
| `/oauth` | 4 |
| `/password` | 1 |
| `/portforward` | 4 |
| `/portforwards` | 1 |
| `/portforwards_lite` | 1 |
| `/reboot_program` | 1 |
| `/restoreconfigureconfirm` | 1 |
| `/security-groups` | 14 |
| `/ssl` | 27 |
| `/status` | 13 |
| `/statusHistory` | 1 |
| `/storagemanagement` | 10 |
| `/stun` | 2 |
| `/stunrule` | 4 |
| `/stunrulelist` | 1 |
| `/stunrulelist_lite` | 1 |
| `/temp-access-tickets` | 1 |
| `/thirdPartyAuthManager` | 9 |
| `/twofapassword` | 1 |
| `/update` | 12 |
| `/v2l` | 1 |
| `/webdav` | 5 |
| `/webservice` | 112 |
| `/webterminal` | 35 |
| `/wol` | 22 |

## Route classification

| Route | Methods | Classification | Probed | Reason |
|---|---|---|---|---|
| `/api/2fa/setting` | PUT | implemented | ok (PUT:200) | Admin 2FA/password/logout handler implemented in restored-go with official JSON contracts. |
| `/api/about-content` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/account-recovery/complete` | POST | implemented | ok (POST:403) | Matches official platform-unavailable 403 JSON response contract. |
| `/api/account-recovery/request` | POST | implemented | ok (POST:403) | Matches official platform-unavailable 403 JSON response contract. |
| `/api/account-recovery/status` | POST | implemented | ok (POST:403) | Matches official platform-unavailable 403 JSON response contract. |
| `/api/backgrounds` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/backgrounds/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:404) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/baseconfigure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/baseconfigure/resource-usage` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/clientidentity/preview` | POST | implemented | ok (POST:400) | Client identity settings, revision validation and preview evaluation implemented in restored-go. |
| `/api/clientidentity/settings` | GET,PUT | implemented | ok (GET:200, PUT:400) | Client identity settings, revision validation and preview evaluation implemented in restored-go. |
| `/api/configure` | GET,POST | implemented | ok (GET:200, POST:200) | Configuration ZIP backup/restore confirmation or file upload base64 handler implemented in restored-go. |
| `/api/cron/boot-status` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/dojobs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/enable` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/expressioncheck` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/group-operation-catalog` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/groups` | DELETE,GET,POST,PUT | implemented | ok (DELETE:200, GET:200, POST:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/groups/collapsed` | PUT | implemented | ok (PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/groups/collapsed/states` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/groups/orderadjustment` | PUT | implemented | ok (PUT:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/groups/taskcount` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/ipv6-selection-test` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/jobs/trigger` | POST | implemented | ok (POST:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/lastlogs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/list` | DELETE,GET,POST,PUT | implemented | ok (DELETE:200, GET:200, POST:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/odhcpdclients` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/taskgrouporderupdate` | PUT | implemented | ok (PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/cron/taskorderadjustment` | PUT | implemented | ok (PUT:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ddns` | DELETE,POST,PUT | implemented | ok (DELETE:200, POST:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/:param/:param` | DELETE | implemented | ok (DELETE:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/:param/:param/option/:param` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/credential-sources` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/enable` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/expanded` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/getipfromcmdtest` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/ip-source-defaults` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/ip-source-test` | POST | implemented | ok (POST:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/ipsectionexpanded` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/ipv6-selection-test` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/lastlogs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/manualSync/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/odhcpdclients` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/recordOrderadjustment/:param` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/router-providers` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/router-ssh-host-key` | POST | implemented | ok (POST:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/router-test` | POST | implemented | ok (POST:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/task/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/taskorderadjustment` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddns/webhooktest` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ddnstasklist` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/action-outbox` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/action-outbox/:param/resolve` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/action-outbox/:param/resolve/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/definitions` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/editor/catalog` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/editor/sample` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/instances` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/instances/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/instances/:param/impact` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/actions/types` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/audit` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/automation-attributes/samples` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/automation-executions` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/automation-objects` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/automation-rules` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/automation-rules/:param` | DELETE,GET,PUT | implemented | ok (DELETE:200, GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/automation-rules/test-match` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/delivery-push/test` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/detector-specs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/event-specs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/:param/action-executions` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/:param/send` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/cleanup` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/cleanup-by-type` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/cleanup-by-type/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/cleanup-by-type/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/events/marker` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/gateway-push/connections` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/gateway-push/connections/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/gateway-push/connections/:param/directory/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/gateway-push/connections/:param/receipts/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/gateway-push/connections/probe` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/gateway-push/test` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/health` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/host-detectors` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/incidents` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/incidents/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/incidents/:param/action` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/module-actions/definitions` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/module-actions/module-targets` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/onboarding` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/onboarding/quick-start` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/overview` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/overview/recent-events` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/processors` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/processors/:param` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/cleanup` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/jobs/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/restored-tasks/resume` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/runtime/reset` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/status` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/switch` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/storage/switch/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/test-events/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/eventcenter/test-events/send` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/execgc` | GET | implemented | ok (GET:200) | System maintenance/validation handler implemented with explicit JSON contract (restart/service mutation is delegated or unavailable). |
| `/api/firewall/capabilities` | GET | intentionally unsupported | ok (GET:404) | Firewall capability discovery is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/firewall/demands` | GET | intentionally unsupported | ok (GET:404) | Firewall recovery demands are unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/firewall/detect` | POST | implemented | ok (POST:200) | IP allowlist file CRUD or firewall status/detect handlers implemented in restored-go. |
| `/api/firewall/recovery` | GET | intentionally unsupported | ok (GET:404) | Firewall recovery is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/firewall/recovery/apply` | POST | intentionally unsupported | ok (POST:404) | Firewall recovery apply is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/firewall/recovery/plans` | POST | intentionally unsupported | ok (POST:404) | Firewall recovery planning is unavailable on this platform; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/firewall/status` | GET | implemented | ok (GET:200) | IP allowlist file CRUD or firewall status/detect handlers implemented in restored-go. |
| `/api/frontend-preferences` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/frontend-preferences/directory-pins` | GET,PATCH | implemented | ok (GET:200, PATCH:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ftpserver/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ftpserver/ipv4list` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ftpserver/lastlogs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ftpserver/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ftpserver/status` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/getfilebase64` | POST | implemented | ok (POST:200) | Configuration ZIP backup/restore confirmation or file upload base64 handler implemented in restored-go. |
| `/api/global-variables/catalog` | GET | implemented | ok (GET:200) | System catalog/network/NTP/IP-test handler implemented in restored-go. |
| `/api/iconlib/browse` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/iconlib/icon` | GET | implemented | ok (GET:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/iconlib/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/iconlib/sources` | GET,POST,PUT | implemented | ok (GET:200, POST:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/iconlib/sources/:param` | DELETE | implemented | ok (DELETE:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/iconlib/sources/:param/enable/:param` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/info` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/blocks` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/blocks/unblock` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/capabilities` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/connections` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/connections/:param/close` | POST | implemented | ok (POST:404) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/endpoints/close` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/exemptions/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/history` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/history/clear` | POST | implemented | ok (POST:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/ip-groups/close` | POST | implemented | ok (POST:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/manifests` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/recent-decisions/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/runtime` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/udp-sessions` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ingress-protection/udp-sessions/:param/close` | POST | implemented | ok (POST:404) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ip-allowlist` | GET | implemented | ok (GET:200) | IP allowlist file CRUD or firewall status/detect handlers implemented in restored-go. |
| `/api/ip-allowlist/file` | GET,PUT | implemented | ok (GET:200, PUT:200) | IP allowlist file CRUD or firewall status/detect handlers implemented in restored-go. |
| `/api/ipdb/avalidDBFiles` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/dbfile` | DELETE | implemented | ok (DELETE:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/download` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/download-tasks` | DELETE,GET,POST | implemented | ok (DELETE:200, GET:200, POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/download-tasks/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/download-tasks/:param/cancel` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/download-tasks/stream` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/instanceorderadjustment` | PUT | implemented | ok (PUT:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/item` | DELETE,POST,PUT | implemented | ok (DELETE:200, POST:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/item/:param/:param` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/items` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/query` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/update-check` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/update-policy/:param` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/update-runs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/update-runs/:param/cancel` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/update-source/:param` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/update/:param` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipdb/upload` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/ipfliter/autorecordipconf` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/ban-history` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/ban-history/export` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/ban-settings` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/bans` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/bans/:param` | PATCH | implemented | ok (PATCH:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/collections` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/collections/:param` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/collections/:param/bind` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/collections/:param/members` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/diagnose` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list/:param` | DELETE,GET,POST,PUT | implemented | ok (DELETE:200, GET:200, POST:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list/:param/:param` | DELETE,GET,PUT | implemented | ok (DELETE:200, GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list/:param/:param/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list/:param/:param/match` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list/subrulelist/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/list/subrulelist/order/:param` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/listlite` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/member-records/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/member-records/:param/remove` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/member-records/:param/summary` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/members/remove-exact` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/oneclickrecord` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/portal/target` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/batch-delete` | POST | implemented | ok (POST:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/clear` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/export` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/refresh-ipinfo` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/search` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/blockedips/stats` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/exact/:param` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/logs/last` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/stats` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrap/stats/reset` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/porttrapconf` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/rule-log/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipfliter/rules/:param/:param/members` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ipregtest` | GET | implemented | ok (GET:200) | System catalog/network/NTP/IP-test handler implemented in restored-go. |
| `/api/local-path-browser/list` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/local-path-browser/mkdir` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/local-path-browser/path` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/local-path-browser/rename` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/local-path-browser/roots` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/login` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/login/challenge` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/login/passkey/begin` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/login/passkey/finish` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/loginappearance/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logout` | PUT | implemented | ok (PUT:200) | Admin 2FA/password/logout handler implemented in restored-go with official JSON contracts. |
| `/api/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/backup/export` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/backup/import` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/backup/jobs/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/backup/jobs/:param/download` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/cleanup` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/export` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/local-path-files` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/locations` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/locations/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/locations/validate` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/query` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/stats` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/storage` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/storage/jobs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/storage/operations` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/stream` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/stream/local-files` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/stream/settings` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/logscenter/streams` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/lucky/service` | PUT | implemented | ok (PUT:200) | System maintenance/validation handler implemented with explicit JSON contract (restart/service mutation is delegated or unavailable). |
| `/api/luckyid/applications` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/applications/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/applications/:param/secret` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/applications/:param/web-callback` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/config` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/entries` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/login-bans` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/passkey-profiles` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/sessions` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/sessions/:param` | DELETE | implemented | ok (DELETE:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/luckyid/state` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/bindings/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/bindings/:param/verify` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/command-replies` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/credentials` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/event-templates` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipient-binding` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipient-binding/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipient-templates` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipient-templates/default` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipient-templates/import` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipient-templates/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipients` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipients/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/recipients/:param/references` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/:param/test` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/bulk` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/export` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/import` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/import/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/channels/order` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/message-plans` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/message-plans/:param` | DELETE,GET,PUT | implemented | ok (DELETE:200, GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/message-plans/:param/impact` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/message-plans/definition` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/message-plans/presentation` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/catalog` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/command-reply` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/command-reply/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/diagnostics` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/effective` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/native-templates/trial` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/network-defaults` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/queue-settings` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/queue-storage` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/queue-storage/cleanup` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/queue/waiting` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/queue/waiting/cancellations/:param` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/queue/waiting/cancellations/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/types` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/types/:param/binding` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/message-channels/types/:param/test` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/modules/:param/2fa/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/:param/2fa/status` | GET | implemented | ok (GET:200) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/:param/backup` | GET | implemented | ok (GET:404) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/:param/maintenance` | GET | implemented | ok (GET:404) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/:param/reset` | POST | intentionally unsupported | ok (POST:400) | Official backend rejects categorized reset for every module (Module does not support categorized reset); explicit JSON 400 response matched. |
| `/api/modules/:param/restore` | POST | implemented | ok (POST:404) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/:param/verify2fa` | POST | implemented | ok (POST:200) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/hidden` | PUT | implemented | ok (PUT:200) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/list` | GET | implemented | ok (GET:200) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/more-features` | PUT | implemented | ok (PUT:200) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/modules/reset-config` | POST | implemented | ok (POST:400) | Module inventory, maintenance, backup/restore and per-module 2FA handlers implemented in restored-go. |
| `/api/natdetect/ws` | GET | implemented | ok (GET:200) | Temp-ticket authenticated NAT detect WebSocket upgrade and JSON message framing implemented; STUN probe returns explicit Unknown result. |
| `/api/nativepasskey/bridge/check` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/enrollment-links/:param` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/enrollment-links/:param/status` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/entries` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/entries/domains` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/state` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/transfer/export` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/transfer/import` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/transfer/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/users` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/users/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/users/:param/credentials/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/nativepasskey/users/:param/enrollment-links` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/netinterfaces` | GET | implemented | ok (GET:200) | System catalog/network/NTP/IP-test handler implemented in restored-go. |
| `/api/ntp/sync` | POST | implemented | ok (POST:200) | System catalog/network/NTP/IP-test handler implemented in restored-go. |
| `/api/oauth/login` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/oauth/status` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/oauth/tmpcode` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/oauth/userinfo` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/password/verify` | PUT | implemented | ok (PUT:200) | Admin 2FA/password/logout handler implemented in restored-go with official JSON contracts. |
| `/api/portforward` | DELETE,POST,PUT | implemented | ok (DELETE:200, POST:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/portforward/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/portforward/enable` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/portforward/ruleorderadjustment` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/portforwards` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/portforwards_lite` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/reboot_program` | GET | implemented | ok (GET:200) | System maintenance/validation handler implemented with explicit JSON contract (restart/service mutation is delegated or unavailable). |
| `/api/restoreconfigureconfirm` | GET | implemented | ok (GET:200) | Configuration ZIP backup/restore confirmation or file upload base64 handler implemented in restored-go. |
| `/api/security-groups` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/grants` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/grants/:param` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/grants/delete` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/identity-bindings/apply` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/identity-bindings/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/identity-catalog` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/lite` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/oauth-users` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/oauth-users/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/users` | GET,POST | implemented | ok (GET:200, POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/users/:param` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/security-groups/users/:param/mounts` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl` | DELETE,GET,POST,PUT | implemented | ok (DELETE:200, GET:200, POST:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/:param` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/:param/acmecancel` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/:param/ip-check` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/:param/platform-deploy` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/:param/platform-deploy/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/:param/platform-deployment` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/ca` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/change` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/device` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/directory` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/export/:param` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/record/:param/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/client-auth/scope/:param/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/credential-sources` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/download` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/flush` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/ip-source/capabilities` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/ip-source/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/lastlogs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/manualsync/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/platform/capabilities` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/platform/certificates` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/setting` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/sslorderadjustment` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/ssl/syncclients` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/status` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/history` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/history/clear` | POST | implemented | ok (POST:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/history/config` | PUT | implemented | ok (PUT:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/history/meta` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/history/process-ranks` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/host-connections` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/host-overview` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/host-process-kill` | POST | implemented | ok (POST:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/host-processes` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/module-overview` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/storage-capacity` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/status/ws` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/statusHistory` | GET | implemented | ok (GET:200) | Status overview/history sampling, config, clear and process-kill REST handlers implemented in restored-go. |
| `/api/storagemanagement/aliyunpan_auth` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/aliyunpan_auth_check/:param` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/aliyunpan_auth_post/:param` | GET | intentionally unsupported | ok (GET:200) | Aliyunpan OAuth callback: key validation is implemented, token exchange is unavailable; explicit JSON key-not-found/unavailable response (official oracle plain-404s). |
| `/api/storagemanagement/enable` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/itemorderadjustment` | PUT | implemented | ok (PUT:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/lastlogs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/list` | DELETE,GET,POST,PUT | implemented | ok (DELETE:200, GET:200, POST:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/litelist` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/storagemanagement/mountlistcheck` | POST | implemented | ok (POST:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/stun/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/stun/ruleorderadjustment` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/stunrule` | DELETE,POST,PUT | implemented | ok (DELETE:200, POST:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/stunrule/enable` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/stunrule/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/stunrule/webhooktest` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/stunrulelist` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/stunrulelist_lite` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/temp-access-tickets` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/list` | GET,POST,PUT | implemented | ok (GET:200, POST:200, PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/list/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/list/:param/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/oidc-sync` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/oidc-sync/preview` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/oidc-sync/sources` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/thirdPartyAuthManager/orderadjustment` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/twofapassword` | GET | implemented | ok (GET:200) | Admin 2FA/password/logout handler implemented in restored-go with official JSON contracts. |
| `/api/update` | POST | implemented | ok (POST:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/cancel` | GET | implemented | ok (GET:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/comfire` | PUT | implemented | ok (PUT:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/download` | POST | implemented | ok (POST:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/online/catalog` | POST | implemented | ok (POST:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/online/probe` | POST | implemented | ok (POST:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/online/readme` | POST | implemented | ok (POST:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/online/sources` | GET | implemented | ok (GET:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/status` | GET | implemented | ok (GET:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/storage` | GET | implemented | ok (GET:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/task` | GET | implemented | ok (GET:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/update/task/:param` | DELETE | implemented | ok (DELETE:200) | Update status/storage/sources/task/upload/download validation handlers implemented in restored-go; supervisor/network execution is explicit. |
| `/api/v2l` | POST | implemented | ok (POST:200) | System maintenance/validation handler implemented with explicit JSON contract (restart/service mutation is delegated or unavailable). |
| `/api/webdav/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webdav/ipv4list` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webdav/lastlogs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webdav/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webdav/status` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/accessdetail` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/backend-errors` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/backend-pool` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/backend-pool/status` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/config` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/corazalogs` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/downloadfolder/:param` | GET | intentionally unsupported | ok (GET:400) | Remote mount file-manager backend is not configured; explicit JSON Invalid mountIndex contract returned. |
| `/api/webservice/:param/:param/dynamic-target-port/status` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/edit-snapshot` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/files/:param` | GET,POST,PUT | intentionally unsupported | ok (GET:404, POST:404, PUT:404) | Remote mount file-manager operations require a configured filesystem backend; explicit JSON not_found contract returned. |
| `/api/webservice/:param/:param/files/:param/archive` | POST | intentionally unsupported | ok (POST:404) | Remote mount archive operations require a configured filesystem backend; explicit JSON not_found contract returned. |
| `/api/webservice/:param/:param/group` | PATCH | implemented | ok (PATCH:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/lastlogs` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/logs` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/:param/updatefolder/cancel/:param` | DELETE | intentionally unsupported | ok (DELETE:200) | Remote mount update-folder workflow requires a configured filesystem backend; explicit JSON ret=0 cancel contract returned. |
| `/api/webservice/:param/:param/updatefolder/confirm` | POST | intentionally unsupported | ok (POST:200) | Remote mount update-folder workflow requires a configured filesystem backend; explicit JSON TempInfoNotFoundOrExpired contract returned. |
| `/api/webservice/:param/:param/updatefolder/upload` | POST | intentionally unsupported | ok (POST:200) | Remote mount update-folder workflow requires a configured filesystem backend; explicit JSON MountIndexOutOfRange contract returned. |
| `/api/webservice/:param/accessdetail` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/disconnect/:param` | DELETE | implemented | ok (DELETE:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/frontRulesDisplayModeChange/:param` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/group-subrule-order` | PATCH | implemented | ok (PATCH:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/httpserver/logs` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/:param/subrulegrouporderupdate` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/auth-pages` | GET,PUT | implemented | ok (GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/auth-pages/preview` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/cgi` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/cgi/:param` | DELETE,GET,PUT | implemented | ok (DELETE:200, GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/cgi/:param/:param` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/cgi/list` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/cgi/selectlist` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/custom-configuration/check` | POST | implemented | ok (POST:400) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/active` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/cancel` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/latest` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/platform-services` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/skip-host` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/start` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/discovery/status/:param` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/error-responses` | GET,PUT | implemented | ok (GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/error-responses/preview` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/frontend-state` | GET,PUT | implemented | ok (GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/groups` | DELETE,GET,POST,PUT | implemented | ok (DELETE:200, GET:200, POST:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/groups/orderadjustment` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/groups/subrulecount` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/human-verification` | GET,PUT | intentionally unsupported | ok (GET:404, PUT:404) | Human verification is a binary/platform-specific feature; explicit JSON 404 unsupported response. |
| `/api/webservice/lastlogs` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/lightpanel/configtemplate` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/logs` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/luckypanel/navigation-intent` | POST | implemented | ok (POST:400) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/message-callback-channels` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/openapi/webseivce/update` | PUT | alias | ok (PUT:404) | Misspelled compatibility alias of /api/webservice/openapi/webservice/update; returns the same explicit JSON unsupported response. |
| `/api/webservice/openapi/webservice/update` | PUT | intentionally unsupported | ok (PUT:404) | OpenAPI update is unavailable in the restored runtime; explicit JSON 404 unsupported response. |
| `/api/webservice/rule/:param` | DELETE,GET,PUT | implemented | ok (DELETE:200, GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/rule/:param/:param/:param` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/ruleorderadjustment` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/rules` | GET,POST | implemented | ok (GET:200, POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/rules_lite` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/settings` | GET,PUT | implemented | ok (GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/statistics/capabilities` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/clear` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/clock/confirm` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/connections/history` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/connections/realtime` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/connections/summary` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/daily` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/daily/insights` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/daily/samples` | DELETE,GET | implemented | ok (DELETE:200, GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/daily/subnet-details` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/diagnosis` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/events` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/events/:param` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/export` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/geo/aggregate` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/geo/rebuild` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/geo/rebuild/cancel` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/geo/rebuild/status` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/history` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/import` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/import/cancel` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/import/start` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/import/status` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/ip-access-logs` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/ip-info-refresh` | GET,POST | implemented | ok (GET:200, POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/ip-info-refresh/cancel` | POST | implemented | ok (POST:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/ip-profile` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/log-search` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/meta` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/rankings` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/realtime` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/recent-ips` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/recent-ips/visits` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/scopes/summary` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/sites` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/storage/thresholds` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/storage/usage` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/summary` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/events` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/events/:param/disposition` | PUT | implemented | ok (PUT:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/events/:param/export` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/live` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/logs` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/summary` | GET | implemented | ok (GET:200) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/transactions` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/statistics/waf/transactions/:param/evidence` | GET | implemented | ok (GET:400) | Webservice statistics contract/API handlers implemented in restored-go (disabled-store baseline shapes matched to oracle). |
| `/api/webservice/tipinfo` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/tipread` | PUT | implemented | ok (PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/user-agent-filter` | GET,PUT | implemented | ok (GET:200, PUT:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/user-agent-filter/check` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/webauth/sessions` | GET | implemented | ok (GET:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/webauth/sessions/:param` | DELETE | implemented | ok (DELETE:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/webauth/sessions/clear-subrule` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webservice/webauth/sessions/delete` | POST | implemented | ok (POST:200) | Webservice extra handler implemented in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/webterminal/attach/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/config` | GET,PUT | implemented | ok (GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connect/:param` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connectionorderadjustment` | PUT | implemented | ok (PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connections` | GET,POST,PUT | implemented | ok (GET:200, POST:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connections/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connections/:param/quickaccess` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connections/:param/ssh-host-key` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/connections/test` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/filebrowser/:param/support` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/globalshortcuts` | GET,PUT | implemented | ok (GET:200, PUT:400) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/logs` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sessions` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sessions/:param` | DELETE,GET | implemented | ok (DELETE:200, GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sessions/:param/remark` | PUT | implemented | ok (PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sessions/:param/stats` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/chmod` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/compress` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/copy` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/decompress` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/download.withoutcompression` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/list` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/mkdir` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/preview-archive` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/read` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/remove` | DELETE | implemented | ok (DELETE:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/rename` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/resolve-link` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/search` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/touch` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/upload` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/upload-streaming` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/sftp/:param/write` | POST | implemented | ok (POST:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/shells` | GET | implemented | ok (GET:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/webterminal/splitlayout` | DELETE,GET,PUT | implemented | ok (DELETE:200, GET:200, PUT:200) | Existing restored-go handler; authenticated live probe confirms non-plain-404 response. |
| `/api/wol/client/state` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/device` | DELETE,POST,PUT | implemented | ok (DELETE:200, POST:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/device/shutdown` | GET,POST | implemented | ok (GET:200, POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/device/wakeup` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/deviceorderadjustment` | PUT | implemented | ok (PUT:400) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/devices` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/devices_lite` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/group/collapsed` | PATCH | implemented | ok (PATCH:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/groups` | PUT | implemented | ok (PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/lastlogs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/layout` | PUT | implemented | ok (PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/logs` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/management` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/quickcontrol` | GET | intentionally unsupported | ok (GET:404) | WOL quick-control service runtime is not available; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/wol/quickcontrol/:param` | GET | intentionally unsupported | ok (GET:404) | WOL quick-control service runtime is not available; explicit JSON 404 unsupported response (official oracle also plain-404s). |
| `/api/wol/service` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/service/configure` | GET,PUT | implemented | ok (GET:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/service/getipv4interface` | GET | implemented | ok (GET:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/ssh/connection` | DELETE,PUT | implemented | ok (DELETE:200, PUT:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/ssh/connection/test` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/ssh/test` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
| `/api/wol/webhooktest` | POST | implemented | ok (POST:200) | Module route/extras implemented or preserved in restored-go; live probe confirms structured non-plain-404 response. |
