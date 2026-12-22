# Lucky 3.10.0 — behavioural Go reconstruction

This branch is the **standalone Go version** of the Lucky 3.10.0 backend
reconstruction. The `main` branch contains the full Rust rewrite (`lucky-rs`)
and embeds this same tree under `restored-go/`.

## What this is

- An independent, from-scratch Go implementation of the Lucky 3.10.0 admin API
  and runtime behaviour, reconstructed from published symbols, disassembly and
  black-box observation of the official binary.
- The official closed-source binary is used only as a development-time oracle:
  nothing here loads it, links against it, or ships any official code.
- **24 modules** are restored, matching the official 3.10.0 module set. The
  Docker management module (25th) exists only in the Rust rewrite on `main`;
  this branch intentionally reports 24 modules.

## Layout

```
auth.go, config.go, server.go, ...   module implementations (70 Go files)
authprotocol/                        login challenge / RSA chunk protocol
data/                                bundled base config + JSON catalogs
test/                                26 behavioural E2E suites (Node, no deps)
tools/                               oracle tooling: elfrepair, pcln, route audit
ROUTE_AUDIT.md / ROUTE_AUDIT.json    619/619 official backend route inventory
GO_RESTORE_PLAN.md                   task board G0–G25
```

## Build

Go 1.27.4 (pinned by `go.mod`):

```sh
GO_BIN=go ./build.sh
# or
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/lucky-restored .
```

`build.sh` writes a static `bin/lucky-restored` (binary is git-ignored).

## Run

```sh
./bin/lucky-restored -cd ./data -port 16601
# HTTPS listens on port+1 by default; use -tls=false for HTTP only, or
./bin/lucky-restored -cd ./data -port 16601 -https-port 16602
./bin/lucky-restored -cd ./data -setconf -key AdminWebListenHttpsPort -value 16701
```

A fresh data directory starts with admin account `lucky` / password `lucky`.
`-rResetUser` resets the account/password to `666` / `666`.

## Tests

Go unit tests:

```sh
go test ./...
```

Behavioural E2E (Node 22+, no npm dependencies; each suite spawns the binary,
picks its own ports and cleans up):

```sh
RESTORED_GO_BIN=$PWD/bin/lucky-restored \
RESTORED_GO_WEB=/path/to/official/web \
node test/e2e_core.mjs
```

`E2E_PORT`, `E2E_G25_PORT` and `E2E_DAV_PORT` select free ports per suite. All
26 suites pass against this branch's binary (**3,953 assertions, 0 failed**)
and against the Rust rewrite's static binary — the same harness is the
acceptance spec for `main`.

## Route audit

`ROUTE_AUDIT.md` / `ROUTE_AUDIT.json` record the 619 official backend routes
inventoried from the official frontend bundle plus the repaired official ELF,
with the matching handler in this tree. `tools/route-audit.mjs` regenerates the
report; `tools/elfrepair` and `tools/pcln` are the oracle helpers.

## Honesty notes

- This is a behavioural reconstruction, not the official source code. Where
  behaviour could not be observed it is implemented to the documented contract
  and covered by the E2E suites in `test/`.
- Registry/network-dependent features (image push/pull, ACME issuance, OAuth
  relays) need outbound network access and are exercised with local fixtures in
  the test suites.
- ARM/MIPS builds are not shipped here; `GOOS`/`GOARCH` are standard Go
  cross-compilation targets.
