# Collector runbook

This repo owns the collector binary, config, migrations, deploy, and systemd units. A separate site process reads the published MariaDB snapshot and display copies of `releases.json` and `packages.json`.

The example install prefix below is `/opt/distrosecurity`. Change paths in the unit files if the collector lives elsewhere.

## Directory layout

- **Prod:** `/opt/distrosecurity/` holds `bin/distrosecurity`, `run.sh`, `config/`, `migrations/`, `.env.example`, and `.env`. Raw feed cache lives at `/var/lib/distrosecurity`.
- **Dev:** copy `.env.example` to `.env` in this repo root. Keep site credentials in the site tree, not in this collector `.env`.

## Environment variables

- **Collector (dev):** copy `.env.example` to `.env` and set `DISTRO_SECURITY_DSN_WRITE`.
- **Collector (prod):** copy `/opt/distrosecurity/.env.example` to `/opt/distrosecurity/.env`, set `DISTRO_SECURITY_DSN_WRITE`, and lock it down (`chown distrosec:distrosec /opt/distrosecurity/.env && chmod 600 /opt/distrosecurity/.env`). The collector service user should not be able to read the site `.env`.
- **Deploy (dev checkout):** set `DISTRO_SECURITY_DEPLOY_DEST` and `DISTRO_SECURITY_SITE_JSON_DIR` in the local `.env`. Those values stay out of git.

## MariaDB

Create a dedicated database and two users: a writer for the collector, and a read-only user for the site.

```sql
CREATE DATABASE IF NOT EXISTS distrosecurity
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'distrosec_write'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_WRITE';
GRANT ALL PRIVILEGES ON distrosecurity.* TO 'distrosec_write'@'127.0.0.1';

CREATE USER IF NOT EXISTS 'distrosec_read'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_READ';
GRANT SELECT ON distrosecurity.* TO 'distrosec_read'@'127.0.0.1';

FLUSH PRIVILEGES;
```

If the site reads MariaDB from another host, create a read-only user for that host and require TLS.

The collector is the sole creator and updater of tables in `distrosecurity`. Readers inspect the singleton `schema_meta` row (`schema_major`, `schema_minor`) and refuse incompatible schemas. The current contract is `1.2`.

## One-time setup

Create the directory before the first `./scripts/push_to_prod.sh`:

```bash
sudo useradd --system --home-dir /var/lib/distrosecurity --shell /usr/sbin/nologin distrosec
sudo install -d -o "$USER" -g "$USER" -m 0755 /opt/distrosecurity
sudo install -d -o distrosec -g distrosec -m 0750 /var/lib/distrosecurity
```

After `./scripts/push_to_prod.sh`, create `/opt/distrosecurity/.env` and install the systemd unit and timer:

```bash
sudo cp /opt/distrosecurity/.env.example /opt/distrosecurity/.env
sudo chown distrosec:distrosec /opt/distrosecurity/.env
sudo chmod 600 /opt/distrosecurity/.env
# edit /opt/distrosecurity/.env with DISTRO_SECURITY_DSN_WRITE

sudo cp scripts/systemd/distrosecurity.service scripts/systemd/distrosecurity.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now distrosecurity.timer
```

Copy the unit files from this checkout with `scp` if you install them from another machine.

## Deploy

From this repo root:

```bash
./scripts/push_to_prod.sh
```

The script reads `DISTRO_SECURITY_DEPLOY_DEST` from `.env` (`user@host:/remote/path`), cross-compiles the Linux binary, and rsyncs `bin/distrosecurity`, `run.sh`, `config/`, `migrations/`, and `.env.example` to that destination. `--filter='P .env'` keeps the live `.env`. The daily timer keeps running and the next `OnCalendar` run uses the new binary. Restart `distrosecurity.timer` only after the unit files change.

For additive (`schema_minor`) changes, deploy and run `/opt/distrosecurity/bin/distrosecurity migrate` (or `run`) first, then deploy and restart the site process that reads the snapshot.

## Display JSON copy

`releases.json` and `packages.json` drive site labels, badges, and methodology tables. After those files change:

```bash
./scripts/sync-site-json.sh
```

That copies both files into `DISTRO_SECURITY_SITE_JSON_DIR`, or into the destination directory passed on the command line. Commit them in the site repo and deploy the site if labels or badges changed. Collector deploy updates the remote collector `config/`. Site deploy updates the display copies.

## Manual runs

`run.sh` loads `.env` from the current directory and executes `./bin/distrosecurity` if present, otherwise `go run ./cmd/distrosecurity`. MariaDB `GET_LOCK` prevents overlap.

```bash
cd /opt/distrosecurity
sudo -u distrosec ./run.sh
sudo -u distrosec ./run.sh prune
sudo -u distrosec ./run.sh list
sudo -u distrosec ./run.sh help [cmd]
```

Filtered and incremental (`-merge`) runs, outbound HTTPS allowlisting, and the 5 GiB disk guard are unchanged from the collector CLI. See `./run.sh help`.

## Disk check

Before switching to `prod`, verify free space and inodes on the collector host (`df -h` and `df -i`). The collector aborts if fewer than 5 GiB remain free.
