# distro-security

Standalone collector and Kaplan-Meier survival estimator measuring the days from public CVE disclosure until a fixed package reaches the Linux distribution repository users install from.

This repo collects, stores, and publishes snapshot metrics. It does not serve a dashboard. The live charts and tables are on [peachymango.org/distro-security](https://www.peachymango.org/distro-security).

Inspired by [patchlag](https://thewingthewong.github.io/patchlag/) as prior art; this implementation is written from scratch in Go with no vendored code from that project.

## Layout

- `cmd/distrosecurity/`: CLI (`migrate`, `fetch`, `compute`, `publish`, `run`, `prune`, `backfill`, `verify`, `list`).
- `run.sh`: convenience wrapper (loads `.env`, invokes `./bin/distrosecurity` if present or `go run ./cmd/distrosecurity`, provides `help [command]`).
- `internal/`:
  - `config/`: JSON config loaders and validation.
  - `collect/`: public vulnerability feed collectors, atomic HTTP caching (`0700`/`0600`), retry, HTTPS-only + redirect-checked SSRF allowlist, private-IP dial blocking, and decompression guards.
  - `join/`: multi-authority Critical rule, observation normalization, metrics rollup, and coordination stats.
  - `survival/`: Kaplan-Meier estimator, Greenwood variance, log-log 95% confidence intervals, truncation, and delta checks.
  - `store/`: MariaDB schema migrations, `schema_meta` version contract, batch inserts, and retention pruning.
- `config/`: `releases.json`, `packages.json`, `featured_cves.json`, `embargo_lists.json`.
- `migrations/`: ordered SQL migrations (`001_init.sql`, ...).
- `docs/`: `METHODOLOGY.md`, `PITFALLS.md`, `DATA_SOURCES.md`, `ADDING_A_DISTRO.md`, `RUNBOOK.md`.
- `scripts/`: `test.sh` (suite runner with pass/skip/fail summary), `gotest/` (JSON test wrapper used by `test.sh`), `push_to_prod.sh` (collector deploy; destination from `.env`), `sync-site-json.sh` (copy display JSON to the site data directory), `systemd/` unit files.
- `tests/`: offline unit and synthetic tests.

## Quick start

```bash
git clone git@github.com:franckhlmartin/distro-security.git
cd distro-security
./scripts/test.sh
./scripts/test.sh -v
./scripts/test.sh -race
go build -o ./bin/distrosecurity ./cmd/distrosecurity
./run.sh help
./run.sh -distro=azure -merge   # refresh one distro into the latest published snapshot
```

`./scripts/test.sh` prints a suite-wide run/passed/skipped/failed tally. `-v` is compact per-package progress (`.` / `F` / `S`); `-vv` is full `go test -v`. Extra arguments go through to `go test`, so `-race` and `-run` work as usual. Raw `go test -race ./tests/...` still works if you do not need the summary.

Required environment variables (loaded from `.env` in the repo root in dev, the collector install directory in prod, or the process environment; see `.env.example`):

- `DISTRO_SECURITY_DSN_WRITE`: MariaDB DSN with privileges on `distrosecurity.*` only.
- `DISTRO_SECURITY_MODE`: `dev` (default; Debian 13 + Ubuntu 24.04, `linux` + `openssl`) or `prod`.
- `DISTRO_SECURITY_CACHE_DIR`: directory for raw content-addressed feed blobs (default `var/distro-security`).

Deploy helpers also read local-only values from `.env`:

- `DISTRO_SECURITY_DEPLOY_DEST`: `user@host:/remote/path` for `./scripts/push_to_prod.sh`.
- `DISTRO_SECURITY_SITE_JSON_DIR`: destination directory for `./scripts/sync-site-json.sh`.

## Schema contract

This binary is the sole creator and updater of tables inside the `distrosecurity` database. Read-only consumers inspect the singleton `schema_meta` row (`schema_major`, `schema_minor`) and verify compatibility before querying. The current contract is `1.2`: `cves.description` holds the CNA English description and `cves.title` holds the CNA title.

Production deploy, systemd install, and the display JSON copy are in [docs/RUNBOOK.md](docs/RUNBOOK.md).

## License

Source code is licensed under Apache-2.0 (see [LICENSE](LICENSE)). Upstream vulnerability data remains under each provider's license (see [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md)).
