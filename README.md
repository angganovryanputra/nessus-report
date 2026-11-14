# Nessus Report Generator

Turns Nessus `.nessus` XML into branded per-IP English PDF reports. Web app (FastAPI + Playwright/Chromium) with a CLI.

## Ringkasan (Bahasa Indonesia)

1. Pastikan Docker dan Docker Compose terpasang di Mini PC (x86_64).
2. Salin konfigurasi: `cp .env.example .env`.
3. Isi `SECRET_KEY` di `.env` (min. 32 karakter): `python -c "import secrets;print(secrets.token_urlsafe(48))"`.
4. Agar hanya bisa diakses lewat Tailscale, isi `BIND_ADDR` dengan IP Tailscale (`tailscale ip -4`).
5. Siapkan folder data: `mkdir -p data && sudo chown -R 1001:1001 data`.
6. Jalankan: `docker compose up -d --build`.
7. Buka `http://<ip-mini-pc>:8080/setup` dan buat akun admin pertama.
8. Update: `git pull && docker compose up -d --build`. Backup: salin folder `./data`.

## Deploy

Requires Docker with Compose on an x86_64 host. The image is built on the official Playwright image (Ubuntu 24.04, Python 3.12, Chromium preinstalled).

```
cp .env.example .env
# edit .env: set SECRET_KEY (>= 32 chars) and, ideally, BIND_ADDR
mkdir -p data && sudo chown -R 1001:1001 data
docker compose up -d --build
curl -fsS http://localhost:8080/healthz
```

The container runs as the non-root `pwuser` (uid 1001). The bind-mounted `./data` must be writable by uid 1001, hence the `chown` above (if Docker creates `./data` for you it will be owned by root and the app fails to start). `./data` holds the SQLite database, uploads, logos and generated PDFs; `TMPDIR=/data/tmp` is set so large (up to 2 GB) multipart uploads spool on the data volume rather than in the container. The container is capped at 12 GB RAM with a 1 GB `/dev/shm` for Chromium.

Playwright is pinned to the same version as the base image tag (`pyproject.toml` and `Dockerfile`: 1.64.1). Bump them together.

## First login (`/setup`)

On a fresh database open `http://<host>:8080/setup`, choose a username and password: this creates the first (admin) user. `/setup` returns 404 once any user exists. Further users are added under Settings. Then create a client, create a request (upload a `.nessus` file, or pull one from Nessus if `NESSUS_*` is configured), review the host table, and generate.

## Update

```
git pull && docker compose up -d --build
```

Data in `./data` is kept. Interrupted imports/reports are recovered on start.

## Backup

Stop the stack (or accept a crash-consistent copy) and copy the directory:

```
docker compose stop && cp -a data data-backup-$(date +%F) && docker compose start
```

## Restricting access

There is no TLS and the app is meant for a trusted network. Bind it to the Tailscale interface only by setting `BIND_ADDR` in `.env` to the host's Tailscale address (`tailscale ip -4`), then `docker compose up -d`. The port is then unreachable from the LAN. If you put it behind an HTTPS reverse proxy, set `SESSION_HTTPS_ONLY=true`.

## Configuration

All settings are environment variables; see `.env.example` for the full annotated list (`SECRET_KEY`, `DATA_DIR`, `WORKERS`, `MAX_UPLOAD_MB`, `AUTO_DELETE_NESSUS`, `RETENTION_DAYS`, `TMP_TTL_DAYS`, `SESSION_HTTPS_ONLY`, `NESSUS_URL`, `NESSUS_ACCESS_KEY`, `NESSUS_SECRET_KEY`, `NESSUS_VERIFY_TLS`, `BIND_ADDR`).

**Security note:** rotate (revoke and regenerate) any Nessus API key that has ever been pasted into a chat, ticket or log, including those used while this tool was designed.

## CLI

Inside the container: `docker compose exec nessus-report nessus-report --help`. Locally:

```
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"      # Linux/macOS: .venv/bin/python
.venv/Scripts/python -m playwright install chromium   # browser used for PDF rendering
```

```
nessus-report generate scan.nessus --out reports/ [--client-name TEXT] [--consultant-name TEXT]
    [--cover A|B|C] [--client-logo logo.png] [--consultant-logo logo.png]
    [--hosts 10.0.0.1,10.0.0.2] [--names names.csv] [--workers N]
```

`names.csv` has columns `ip,name` (header row optional). Exit code 1: a host failed
validation (no PDF written for it); exit code 2: the file could not be parsed.

## Running tests

```
.venv/Scripts/python -m pytest
```

### Golden tests

Golden tests check computed figures against a real scan. Both the scan and its expected values are client data and live outside the repo (never commit them). Put `scan.expected.json` next to the fixture and set both env vars; the tests are skipped when either file is missing:

```
NESSUS_GOLDEN_FIXTURE=/path/to/scan.nessus NESSUS_GOLDEN_EXPECTED=/path/to/scan.expected.json .venv/Scripts/python -m pytest
```

`NESSUS_GOLDEN_EXPECTED` defaults to the fixture path with `.expected.json` in place of `.nessus`. All expected values are read through the `golden` fixture in `tests/conftest.py`.

## Performance (reference)

Measured end to end through the web UI, in this Docker image (4 workers, `WORKERS=4`) on a Windows laptop running Docker Desktop (Linux VM, ~7.7 GiB RAM), with a real 165 MB scan of 177 hosts:

| Step | Wall time |
| --- | --- |
| Upload + import (165 MB, 177 hosts) | ~46 s |
| Generate all 177 PDFs | ~397 s (~6.6 min, ~2.2 s per PDF effective) |

Container memory peaked around 1.1 GiB. Expect similar or better on the AMD Mini PC; treat these as a rough guide, not a guarantee.
