# Internal Mini PC Deployment Runbook

Target hardware reference: **GMKtec NucBox EVO-X1** (AMD Ryzen AI 9 HX 370 12C/24T, 32 GB RAM, NVMe SSD, Windows 11 Pro / Docker Desktop or Linux Docker Engine).

## 1. Environment Preparation

1. Copy `.env.example` to `.env` (or run `./scripts/setup.sh 127.0.0.1` on Linux/Git Bash):
   - Generate a unique `SECRET_KEY` (`python -c "import secrets; print(secrets.token_urlsafe(48))"`).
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

2. Static default accounts in `.env`:
   - `DEFAULT_ADMIN_USER=admin` / `DEFAULT_ADMIN_PASSWORD=AdminPGNCOM#2026`
   - `DEFAULT_OPERATOR_USER=operator` / `DEFAULT_OPERATOR_PASSWORD=OperatorPGNCOM#2026`
   - Accounts are seeded idempotently on first container boot without overwriting existing users. Rotate both passwords right after first sign-in at `/account/password`.

## 2. Build & Start Container

```sh
docker compose up -d --build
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
  powershell.exe -ExecutionPolicy Bypass -File "D:\0x3. Projects\nessus-report\scripts\backup.ps1" -OutDir "D:\Backups\nessus-report"
  ```
- **Linux cron (daily 02:00):**
  ```cron
  0 2 * * * /opt/nessus-report/scripts/backup.sh /var/backups/nessus-report
  ```

Always store `.env` securely offline alongside database backups; without the original `SECRET_KEY`, saved Nessus API keys in `app.db` cannot be decrypted.
