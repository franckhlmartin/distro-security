#!/usr/bin/env bash
# Copy display JSON into the site data directory.
# Usage: ./scripts/sync-site-json.sh [dest-dir]
# dest-dir defaults to DISTRO_SECURITY_SITE_JSON_DIR from the environment or .env.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

dest="${1:-}"
if [ -z "$dest" ] && [ -z "${DISTRO_SECURITY_SITE_JSON_DIR+x}" ] && [ -f "$root/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$root/.env"
    set +a
fi
if [ -z "$dest" ]; then
    dest="${DISTRO_SECURITY_SITE_JSON_DIR:-}"
fi

if [ ! -f "$root/config/releases.json" ] || [ ! -f "$root/config/packages.json" ]; then
    echo "Error: config/releases.json and config/packages.json are required" >&2
    exit 1
fi

if [ -z "$dest" ]; then
    echo "Error: destination directory is required." >&2
    echo "Pass dest-dir, or set DISTRO_SECURITY_SITE_JSON_DIR in .env (see .env.example)." >&2
    exit 1
fi

mkdir -p "$dest"
cp "$root/config/releases.json" "$dest/releases.json"
cp "$root/config/packages.json" "$dest/packages.json"
echo "Copied releases.json and packages.json to $dest"
