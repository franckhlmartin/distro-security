#!/bin/bash

# Deploy the distro-security collector to DISTRO_SECURITY_DEPLOY_DEST.
# Run from the distro-security repo root.
# DEST format: [user@]host:/remote/path

set -euo pipefail

if [ ! -f "go.mod" ] || [ ! -d "cmd/distrosecurity" ] || [ ! -d "config" ] || [ ! -d "migrations" ]; then
    echo "Error: This script must be run from the distro-security project root directory"
    echo "   Expected: go.mod, cmd/distrosecurity/, config/, migrations/"
    echo "   Current directory: $(pwd)"
    exit 1
fi

if [ -z "${DISTRO_SECURITY_DEPLOY_DEST+x}" ] && [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
fi

DEST="${DISTRO_SECURITY_DEPLOY_DEST:-}"
if [ -z "$DEST" ]; then
    echo "Error: DISTRO_SECURITY_DEPLOY_DEST is unset or empty." >&2
    echo "Set it in .env as user@host:/remote/path (see .env.example)." >&2
    exit 1
fi
if [[ ! "$DEST" =~ ^[^[:space:]:]+:/.+ ]]; then
    echo "Error: DISTRO_SECURITY_DEPLOY_DEST must look like user@host:/remote/path" >&2
    exit 1
fi

SSH_TARGET="${DEST%%:*}"
REMOTE_PATH="${DEST#*:}"
REMOTE_PATH="${REMOTE_PATH%/}"

echo "Building distro-security collector for Linux x86_64..."
mkdir -p bin
GOOS=linux GOARCH=amd64 go build -o bin/distrosecurity ./cmd/distrosecurity

TEMP_DIR=$(mktemp -d)
echo "Staging files in: $TEMP_DIR"
mkdir -p "$TEMP_DIR/bin"
cp bin/distrosecurity "$TEMP_DIR/bin/distrosecurity"
cp -r config "$TEMP_DIR/"
cp -r migrations "$TEMP_DIR/"
cp .env.example "$TEMP_DIR/.env.example"
install -m 755 run.sh "$TEMP_DIR/run.sh"

# mktemp -d is 0700; keep the remote collector directory world-executable.
chmod 755 "$TEMP_DIR"

echo "Uploading distro-security collector to $DEST ..."
rsync -avz --delete \
    --filter='P .env' \
    --include='bin/' \
    --include='bin/distrosecurity' \
    --include='run.sh' \
    --include='config/' \
    --include='config/**' \
    --include='migrations/' \
    --include='migrations/**' \
    --include='.env.example' \
    --exclude='*' \
    "$TEMP_DIR/" "$DEST"

ssh "$SSH_TARGET" "chmod 755 $(printf '%q' "$REMOTE_PATH")"
rm -rf "$TEMP_DIR"
rm -f bin/distrosecurity

echo "Done: $DEST"
echo "Don't forget to:"
echo "   - Keep the remote .env mode 600 and owned by the collector service user"
echo "   - Restart distrosecurity.timer only after the unit files change"
echo "   - Copy config/releases.json and config/packages.json to the site data directory with ./scripts/sync-site-json.sh when labels or badges change"
