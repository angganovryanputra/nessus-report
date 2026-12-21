# Internal Mini PC Deployment Runbook

Target hardware reference: **GMKtec NucBox EVO-X1** (AMD Ryzen AI 9 HX 370 12C/24T, 32 GB RAM, NVMe SSD, Windows 11 Pro / Docker Desktop or Linux Docker Engine).

## 1. Environment Preparation

1. Copy `.env.example` to `.env` (or run `./scripts/setup.sh 127.0.0.1` on Linux/Git Bash):
   - `setup.sh` generates a unique `SECRET_KEY` and `UPDATER_TOKEN` (the token lets the app ask the updater sidecar to update; compose refuses to start while it is empty). To do it by hand: `SECRET_KEY` with `python -c "import secrets; print(secrets.token_urlsafe(48))"` and `UPDATER_TOKEN` with any long random string.
   - Keep `BIND_ADDR=127.0.0.1` when serving internally through Tailscale Serve or a local Caddy HTTPS proxy.
   - Tune resources for Mini PC efficiency (defaults already calibrated for 32 GB Ryzen AI 9):
     ```dotenv
     WORKERS=4
     MEM_LIMIT=6g
     CPU_LIMIT=6.0
     RETENTION_DAYS=60
     TMP_TTL_DAYS=3
     AUTO_DELETE_NESSUS=true
     ```
   - On 8–16 GB / 4-core Mini PCs, lower `WORKERS=2` and `MEM_LIMIT=4g`.

2. Seed accounts in `.env`:
   - Leave `DEFAULT_ADMIN_PASSWORD` and `DEFAULT_OPERATOR_PASSWORD` empty to get the static defaults (`admin` / `NessusAdmin#2026`, `operator` / `NessusOperator#2026`), or set your own.
   - Accounts are created on first container boot while no user exists. Change both passwords after the first sign-in at `/account/password`.

## 2. Pull & Start Container

The image comes from GHCR; nothing is built on the Mini PC.

```sh
docker compose pull
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8080/healthz
```

## 3. Recommended Internal HTTPS Exposure (Tailscale Serve)

Expose the web portal only to authorized tailnet members over automatic TLS:

```sh
tailscale serve --bg http://127.0.0.1:8080
```

Set `SESSION_HTTPS_ONLY=true` in `.env` and recreate the container (`docker compose up -d`) so session cookies carry the `Secure` flag.

## 4. Scheduled Online Backups

Because SQLite runs in WAL mode with `Host.data_gz` snapshots preserved even after `RETENTION_DAYS` archives PDFs:

- **In-UI (on demand):** Admin signs in -> *Settings* -> **Download backup (ZIP)** (`/settings/backup`).
- **Windows Task Scheduler (daily):**
  ```powershell
  powershell.exe -ExecutionPolicy Bypass -File "C:\nessus-report\scripts\backup.ps1" -OutDir "C:\Backups\nessus-report"
  ```
- **Linux cron (daily 02:00):**
  ```cron
  0 2 * * * /opt/nessus-report/scripts/backup.sh /var/backups/nessus-report
  ```

Always store `.env` securely offline alongside database backups; without the original `SECRET_KEY`, saved Nessus API keys in `app.db` cannot be decrypted.

## 5. Updates

Updating is a pull of a newer image, so `./data` and `.env` stay as they are:

- **In the app:** admin, *Settings › Updates* (`/settings/updates`), then **Update now**. A backup ZIP is written to `data/backups/` first.
- **Terminal:** `docker compose pull && docker compose up -d`.
- **Pin or roll back:** set `IMAGE_TAG=sha-<old7>` (or `stable`, `X.Y.Z`) in `.env` and run `docker compose up -d`.

The `updater` service holds the Docker socket and publishes no port. The Mini PC only needs outbound access to `ghcr.io`, both for images and for the update check (set `UPDATE_CHECK=false` to skip the check). Full guide, rollback and migration from `--build` installs: [UPDATING.md](UPDATING.md).
