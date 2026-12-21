#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

show_help() {
  local topic="${1:-}"
  case "$topic" in
    "")
      cat <<'EOF'
Usage: ./run.sh [command] [flags]

Reads DISTRO_SECURITY_MODE (dev or prod; default: dev) and
DISTRO_SECURITY_DSN_WRITE from .env in this directory. Uses
./bin/distrosecurity if present, otherwise "go run ./cmd/distrosecurity".

Commands:
  run        Fetch, compute metrics, and publish (default)
  fetch      Fetch feeds and store observations in a new snapshot
  compute    Compute metrics for an existing snapshot (-snapshot=<id>)
  publish    Publish an existing snapshot to publish_log (-snapshot=<id>)
  migrate    Apply pending SQL migrations and verify schema_meta
  prune      Delete aged-out raw observations (keeps monthly metrics)
  backfill   Reconstruct synthetic past month-end metrics (-months=12)
  verify     Record verification status for conditional distros
  list       List configured distros, releases, and canonical packages
  help       Show this message, or "./run.sh help <command>" for details

Environment (.env):
  DISTRO_SECURITY_DSN_WRITE            Required (except help/list). MariaDB DSN.
  DISTRO_SECURITY_MODE                 dev (default) or prod.
  DISTRO_SECURITY_CACHE_DIR            Override raw feed cache directory.
  DISTRO_SECURITY_AL2023_UPDATEINFO_URL Optional AL2023 updateinfo XML URL.

Run "./run.sh help <command>" (or "./run.sh <command> --help") for a detailed
manual of each command.
EOF
      ;;
    run)
      cat <<'EOF'
Usage: ./run.sh [run] [flags]

End-to-end daily pipeline: acquires the DB lock, applies migrations, syncs
config/*.json, fetches feeds, computes survival metrics and package
coordination, and publishes the snapshot to publish_log.

Guards (prod mode only):
  - Free disk: requires at least 5 GiB free in the cache directory.
  - Stale feed: aborts if kev or debian is older than 14 days (skipped when
    -distro or -package is set).
  - Row-drop: aborts if parsed observations drop > 20% vs. the last published
    snapshot (skipped when -distro or -package is set).

Filtered runs:
  When -distro or -package is supplied without -merge, the snapshot is saved
  with status='ok' and publish_log is NOT updated so a partial run cannot
  overwrite the live site. Pass -merge to carry over all unchanged rows from
  the latest published snapshot, recompute metrics, and publish atomically
  (or pass -allow-partial-publish to publish standalone). In dev mode, a
  requested distro with no dev_track: true release falls back per distro to
  all of its track: true releases. Requesting a RHEL-proxied distro
  (centos-stream, almalinux, rocky, oracle) automatically fetches RHEL
  exposure data without storing RHEL rows.

Flags:
  -distro=<list>          Comma-separated distros (e.g. debian,ubuntu)
  -package=<list>         Comma-separated canonical packages (e.g. openssl,linux)
  -merge                  Merge filtered rows into latest published snapshot and publish
  -allow-partial-publish  Update publish_log even when filtered (standalone, no merge)
  -allow-nc-nd            Opt in to CC-BY-NC-ND feeds (e.g. wolfi)
  -mode=<dev|prod>        Override DISTRO_SECURITY_MODE
  -cache=<dir>            Override raw feed cache directory
  -config=<dir>           Override JSON config directory

Examples:
  ./run.sh
  ./run.sh -distro=debian -package=openssl
  ./run.sh -distro=azure -merge
  ./run.sh -distro=debian -allow-partial-publish
  ./run.sh -mode=prod -distro=almalinux,rocky -package=openssl
EOF
      ;;
    fetch)
      cat <<'EOF'
Usage: ./run.sh fetch [flags]

Runs only the ingestion stage: downloads feeds, joins CVEs against configured
releases/packages, upserts cves, and inserts raw rows into observations for a
new snapshot ID (printed on completion). Does NOT compute metrics or update
publish_log.

Useful when inspecting raw observations before computing/publishing, or when
iterating on metric calculations against an already-fetched snapshot.

Guards:
  - Prod mode checks for at least 5 GiB free disk in -cache.
  - Full (unfiltered) runs enforce the 20% row-drop guard against the latest
    published snapshot.

Flags:
  -distro=<list>          Comma-separated distros (see "./run.sh list")
  -package=<list>         Comma-separated canonical packages
  -allow-nc-nd            Opt in to CC-BY-NC-ND feeds (e.g. wolfi)
  -mode=<dev|prod>        Override DISTRO_SECURITY_MODE
  -cache=<dir>            Override raw feed cache directory
  -config=<dir>           Override JSON config directory

Examples:
  ./run.sh fetch -distro=ubuntu -package=linux,openssl
  ./run.sh fetch -distro=azure
EOF
      ;;
    compute)
      cat <<'EOF'
Usage: ./run.sh compute -snapshot=<id> [flags]

Reads raw observations for an existing snapshot, computes Kaplan-Meier survival
metrics (including default, exclude_wontfix, and include_point_release
sensitivities) and package coordination rows, and writes them to the metrics
and package_coordination tables. Does NOT download feeds or touch publish_log.

Flags:
  -snapshot=<id>          Required. Snapshot ID printed by fetch/run
                          (e.g. 2026-12-18T162000Z).
  -config=<dir>           Override JSON config directory

Example:
  ./run.sh compute -snapshot=2026-12-18T162000Z
EOF
      ;;
    publish)
      cat <<'EOF'
Usage: ./run.sh publish -snapshot=<id> [flags]

Atomically marks an existing computed snapshot as published and appends it to
publish_log, making it the active snapshot served by /distro-security (the web
server picks it up once its 5-minute TTL cache expires).

Use this to promote a snapshot created with fetch + compute, a filtered run,
or to roll back to an earlier known-good snapshot.

Flags:
  -snapshot=<id>          Required. Snapshot ID to publish.

Example:
  ./run.sh publish -snapshot=2026-12-18T162000Z
EOF
      ;;
    migrate)
      cat <<'EOF'
Usage: ./run.sh migrate [flags]

Acquires the advisory DB lock, runs any unapplied SQL files in migrations/ in
order, records them in schema_migrations, and updates schema_meta (refusing to
downgrade across schema_major). Does not fetch feeds or write snapshot data.

Note: every other DB command runs migrations automatically on startup, so you
only need "migrate" standalone during initial setup or release checks.

Flags:
  -migrations=<dir>       Override SQL migrations directory
  -config=<dir>           Override JSON config directory

Example:
  ./run.sh migrate
EOF
      ;;
    prune)
      cat <<'EOF'
Usage: ./run.sh prune [flags]

Deletes aged-out raw rows from observations while keeping precomputed monthly
metrics and snapshot history intact.

Retention policy:
  - prod: keeps daily raw observations for 35 days and weekly snapshots for
          24 months.
  - dev:  keeps daily raw observations for 2 days (0 weekly months).

Flags:
  -mode=<dev|prod>        Override DISTRO_SECURITY_MODE

Example:
  ./run.sh prune
  ./run.sh prune -mode=prod
EOF
      ;;
    backfill)
      cat <<'EOF'
Usage: ./run.sh backfill [flags]

Reconstructs synthetic past month-end metrics by taking the latest published
snapshot's observations and re-censoring them as of each prior month-end
(CVEs disclosed later are dropped; fixes dated later are treated as still open
on that date). Existing month-end snapshots are skipped, so backfill is safe
to re-run.

Requires at least one published snapshot in publish_log.

Flags:
  -months=<n>             Number of past month-ends to generate (default: 12)
  -mode=<dev|prod>        Override DISTRO_SECURITY_MODE

Example:
  ./run.sh backfill -months=12
EOF
      ;;
    verify)
      cat <<'EOF'
Usage: ./run.sh verify [flags]

Writes the verification gate statuses for conditional/unscored distros
(amazon, azure, alpine, fedora, wolfi) into distro_verification so the site
and methodology page reflect why each is currently off the main leaderboard.
Does not fetch external feeds.

Example:
  ./run.sh verify
EOF
      ;;
    list)
      cat <<'EOF'
Usage: ./run.sh list [flags]

Prints all distros and releases configured in config/releases.json (with
[unscored] and [off] markers) and all canonical packages in config/packages.json
(with category and [dev] markers). Does not require .env or a DB connection.

Flags:
  -config=<dir>           Override JSON config directory

Example:
  ./run.sh list
EOF
      ;;
    help)
      cat <<'EOF'
Usage: ./run.sh help [command]

Shows the overview manual, or detailed help for one command:
run, fetch, compute, publish, migrate, prune, backfill, verify, list.
EOF
      ;;
    *)
      echo "Unknown command: $topic" >&2
      echo "Run \"./run.sh help\" to see available commands." >&2
      exit 2
      ;;
  esac
}

case "${1:-}" in
  help|-h|--help)
    show_help "${2:-}"
    exit 0
    ;;
esac

CMD="run"
if [[ $# -gt 0 && "$1" != -* ]]; then
  CMD="$1"
  shift
fi

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      show_help "$CMD"
      exit 0
      ;;
  esac
done

if [[ "$CMD" == "list" ]]; then
  if [[ -x ./bin/distrosecurity ]]; then
    exec ./bin/distrosecurity list "$@"
  fi
  exec go run ./cmd/distrosecurity list "$@"
fi

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
elif [[ -z "${DISTRO_SECURITY_DSN_WRITE:-}" ]]; then
  echo "Error: .env not found in $(pwd) and DISTRO_SECURITY_DSN_WRITE is unset." >&2
  echo "Copy .env.example to .env and fill in DISTRO_SECURITY_DSN_WRITE." >&2
  exit 1
fi

MODE="${DISTRO_SECURITY_MODE:-dev}"

if [[ -x ./bin/distrosecurity ]]; then
  exec ./bin/distrosecurity "$CMD" -mode="$MODE" "$@"
fi

exec go run ./cmd/distrosecurity "$CMD" -mode="$MODE" "$@"
