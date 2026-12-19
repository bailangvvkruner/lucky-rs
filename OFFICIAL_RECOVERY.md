# Official Lucky v3.10.0 recovery notes

The Rust rewrite targets behavioural parity with the official Lucky 3.10.0 build.

## Artifacts recovered from the official binary

The official `lucky_3.10.0_Linux_x86_64.tar.gz` release is packed with a modified
UPX 5.22. It was unpacked at runtime and its full Go 1.27.4 symbol table and
frontend bundle were recovered for reference:

- 25 official modules: `["ingressprotection","logscenter","thirdPartyAuthManager",`
  `"messagechannels","ssl","acme","eventcenter","ipfilter","securitygroups",`
  `"nativepasskey","cron","storagemanagement","webterminal","ddns","wol",`
  `"ftpserver","webdav","portforward","iconlib","luckyid","reverseproxy","stun",`
  `"luckypanel","ipdb"]`
- 232 JS chunks, 133 CSS files, WOFF2 font: served at `/lucky/official/`
- Official API login: `GET /api/login/challenge` with `Lucky-Login-Session`,
  `POST /api/login` `{challengeId, cipherText}` -> JWT in `Lucky-Admin-Token`.

## Frontend compatibility route

`/lucky/official/` serves `web/official.html` and the official static bundle.
The page configures `currentBaseURL=/lucky/` before bootstrap so every API call
uses the Rust backend (`/lucky/api/...`). The default `/lucky/` console remains
the pure-Rust Yew/WASM UI.
