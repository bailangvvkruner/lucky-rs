# restored-go

Behaviour-compatible Go source reconstruction of Lucky 3.10.0.

- Published standalone on the **`restored-go` branch** of this repository
  (`git clone -b restored-go https://github.com/bailangvvkruner/lucky-rs.git`),
  where this directory is the repository root.
- Built independently with Go 1.27.4 (`GO_BIN=go ./build.sh`); does not depend
  on the downloaded official binary at runtime.
- 24 official modules restored (Docker management only exists in the Rust
  rewrite on `main`, which reports 25).
- 26 behavioural E2E suites in `test/` (`RESTORED_GO_BIN=... RESTORED_GO_WEB=... node test/e2e_core.mjs`);
  `ROUTE_AUDIT.md`/`ROUTE_AUDIT.json` hold the 619/619 official route audit.
- Task board: `../GO_RESTORE_PLAN.md` (also shipped as `GO_RESTORE_PLAN.md` on
  the standalone branch).
- Release artifact: static `lucky-restored-go-linux-amd64` attached to the
  GitHub release.
