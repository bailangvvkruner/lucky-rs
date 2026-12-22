# restored-go

Behaviour-compatible Go source reconstruction of Lucky 3.10.0.

- Published standalone on the **`restored-go` branch** of this repository
  (`git clone -b restored-go https://github.com/bailangvvkruner/lucky-rs.git`),
  where this directory is the repository root.
- Built independently with Go 1.27.4 (`GO_BIN=go ./build.sh`); does not depend
  on the downloaded official binary at runtime.
- 25 official modules restored, including the Docker management module
  (`docker.go`, `docker_containers.go`, `docker_files.go`, `docker_images.go`,
  `docker_volumes.go`, `docker_compose.go`): a real Docker Engine API client
  over the Unix socket plus containers/files, images (build/import/load/push/
  filesystem), the image upgrade ("换底层镜像") pipeline, volumes with
  tar.gz backup/restore, networks, compose (YAML parse, preflight, up/down,
  backups) and task/monitor/prune/settings endpoints.
- 27 behavioural E2E suites in `test/`, including `test/e2e_docker.mjs`
  (106 checks, real daemon, disposable containers only);
  `RESTORED_GO_BIN=... RESTORED_GO_WEB=... node test/e2e_core.mjs`.
  `ROUTE_AUDIT.md`/`ROUTE_AUDIT.json` hold the 619/619 official route audit.
- Task board: `../GO_RESTORE_PLAN.md` (also shipped as `GO_RESTORE_PLAN.md` on
  the standalone branch).
- Release artifact: static `lucky-restored-go-linux-amd64`
  (**20,144,288 B**, sha256
  `b45e24551d2939d770a96691080d07a9d1a55a31b175fcced87f53629e93280b`) attached to
  the GitHub release; reproducible with `GO_BIN=go ./build.sh`
  (`-trimpath -buildvcs=false -ldflags "-s -w"`).
