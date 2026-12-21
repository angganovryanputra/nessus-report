<p align="center">
  <img src="docs/images/logo.png" alt="Nessus Report Generator logo" width="128">
</p>

<h1 align="center">Nessus Report Generator</h1>

<p align="center">
  <strong>Turn Nessus scans into branded, per-host &amp; executive portfolio PDF reports, Excel remediation trackers, and retest comparisons — in one self-hosted container optimized for internal Mini PCs.</strong>
</p>

<p align="center">
  <a href="https://www.python.org/"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white"></a>
  <a href="https://fastapi.tiangolo.com/"><img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-web%20app-009688?logo=fastapi&logoColor=white"></a>
  <a href="https://playwright.dev/python/"><img alt="Playwright Chromium PDF" src="https://img.shields.io/badge/PDF-Playwright%20Chromium-2EAD33?logo=playwright&logoColor=white"></a>
  <a href="https://github.com/angganovryanputra/nessus-report/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/angganovryanputra/nessus-report/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/angganovryanputra/nessus-report/actions/workflows/release.yml"><img alt="Release" src="https://github.com/angganovryanputra/nessus-report/actions/workflows/release.yml/badge.svg"></a>
  <a href="#quick-start"><img alt="Docker Compose" src="https://img.shields.io/badge/deploy-Docker%20Compose-2496ED?logo=docker&logoColor=white"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-yellow"></a>
</p>

<p align="center">
  <img src="docs/images/cover-d.png" alt="PGNCOM Executive Cover D with Dark Slate canvas, cyan accent, risk snapshot and corporate masthead" width="32%">
  <img src="docs/images/report-page-1.png" alt="Nessus vulnerability report executive summary with risk posture grade, severity counts, exploitability indicators and CVSS v3 distribution" width="32%">
  <img src="docs/images/report-page-4.png" alt="Nessus finding details page with VPR, CVSS, EPSS, exploit maturity and remediation commands" width="32%">
</p>

**Nessus Report Generator** converts **Tenable Nessus** `.nessus` (XML) exports (via upload or direct Nessus API sync) into **enterprise per-host PDFs**, a **consolidated multi-host Executive Roll-Up PDF** (`00_Executive_Summary.pdf`), and **formula-safe Excel (`.xlsx`) / CSV remediation trackers**, in both **English (`en`)** and **Bahasa Indonesia (`id`)**.

Designed for internal VA/PT teams and SOCs running on dedicated Mini PCs (such as **GMKtec NucBox EVO-X1** / Ryzen Mini PCs behind Tailscale), it runs completely offline in a single container with zero external SaaS dependencies, lazy shared Chromium rendering, NVMe-friendly SQLite WAL storage, and built-in PGNCOM branding.

<table>
  <tr>
    <td width="50%"><img src="docs/images/request-hosts.png" alt="Request workbench with severity pills, filters, bulk selection tools, progress bar and one-click Executive PDF / Excel exports"></td>
    <td width="50%"><img src="docs/images/client-branding.png" alt="Client branding studio with Cover A to I cards, language selector, colour picker and scaled live cover preview"></td>
  </tr>
  <tr>
    <td align="center">Host workbench: severity pills, bulk IP tools, live queue &amp; exports</td>
    <td align="center">Per-client branding studio with cover choice &amp; ID/EN preview</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/new-request.png" alt="New request form: choose New Assessment or Retest, language, cover and Nessus scan or file upload"></td>
    <td width="50%"><img src="docs/images/settings-nessus.png" alt="Nessus connection settings: encrypted API keys, credential keygen and connection test"></td>
  </tr>
  <tr>
    <td align="center">Pull scans and finished runs straight from Nessus or upload .nessus</td>
    <td align="center">Nessus API keys: paste, generate, test</td>
  </tr>
</table>

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Updating](#updating)
- [Default credentials &amp; demo data](#default-credentials--demo-data)
- [Using the app](#using-the-app)
- [What a report contains](#what-a-report-contains)
- [Configuration](#configuration)
- [Deployment and operations](#deployment-and-operations)
- [CI/CD](#cicd)
- [Design](#design)
- [CLI](#cli)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [License](#license)

## Features

- **Per-Host &amp; Consolidated Portfolio PDFs:** Generates `<IP>_<ServerName>[_Retest].pdf` per server plus an on-demand **Executive Roll-Up Summary PDF** (`00_Executive_Summary[_Retest].pdf`) featuring Host Risk Matrix, SLA buckets, and Top 15 Cross-Host Findings (automatically bundled in the request ZIP).
- **PGNCOM Cover D &amp; Multi-Client Branding:** Ships with transparent PGNCOM corporate logo fallback and **9 cover designs (A Editorial, B Sidebar, C Image header, D Executive dark, E Formal, F Diagonal, G Split panel, H Executive Asymmetric, I Cyber Dark Frame)**, custom client logos, brand colour, custom title/footer, document-number pattern (`{year}`, `{ticket}`, `{ip}`, `{seq}`), and scaled live preview.
- **Bilingual Reporting (`en` / `id`):** Per-client default language with per-request override (`English` or `Bahasa Indonesia`), localized covers, dates, TOC, risk grades, SLA policy, charts, narratives, and appendices.
- **Excel (`.xlsx`) &amp; CSV Remediation Trackers:** Two-sheet styled Excel workbook (`Executive Summary` + `Findings Tracker` with computed SLA due dates, KEV flags, and `Owner` / `Remediation Status` / `Notes` columns), protected against spreadsheet formula injection (`=`, `+`, `-`, `@`).
- **Mini PC Efficiency Architecture:** Single shared lazy Playwright Chromium instance (auto-closes when idle, auto-restarts on crash/render cap), event-driven `WorkerPool` wakeups (zero SQLite idle write polling), compact `ServiceItem` BLOB serialization, deferred `Host.data_gz` loading, and NVMe-safe incremental vacuum.
- **Enterprise Operator Workbench &amp; Security:** Responsive strict-CSP web UI with a left sidebar (off-canvas drawer on tablets and phones), a report-workflow lane on the dashboard, a four-step progress rail on each request, self-hosted IBM Plex fonts, bulk quick-select tools, stale-PDF detection banner after metadata edits, Retry Failed &amp; Cancel Queue actions, self-service password rotation (`/account/password`), admin user password resets, online SQLite + `assets/` ZIP backup (`/settings/backup`), and admin RBAC guardrails on destructive actions.
- **Validation &amp; Retest Integrity:** Streaming XML parser validates host counts before rendering (`reconcile()`). Retests match hosts by IP and categorize Fixed, Partially Fixed, Still Open, and New findings alongside scan authentication parity checks.

## Quick start

Requirements: Docker Engine with the Compose plugin (Linux, or Windows Docker Desktop). The image is pulled from GHCR, so nothing is built on the machine.

```sh
git clone https://github.com/angganovryanputra/nessus-report.git && cd nessus-report
./scripts/setup.sh 127.0.0.1         # keep 127.0.0.1 for Tailscale Serve / Caddy reverse proxy
docker compose pull
docker compose up -d
```

On Windows run `setup.sh` in Git Bash or WSL (it is a POSIX shell script); the `docker compose` commands work in any shell.

`scripts/setup.sh` copies `.env.example` to `.env`, generates a strong random `SECRET_KEY` and `UPDATER_TOKEN`, sets `BIND_ADDR`, and creates `./data`. It never overwrites an existing `.env`, `SECRET_KEY` or `UPDATER_TOKEN`. Sign in with the [static default accounts](#default-credentials--demo-data) and change their passwords. Compose refuses to start while `UPDATER_TOKEN` is empty, the same way the app refuses an empty `SECRET_KEY`.

Check service health:

```sh
docker compose ps                          # STATUS shows (healthy)
curl -fsS http://127.0.0.1:8080/healthz    # {"status":"ok","version":"0.1.0","commit":"<sha>"}
```

Two containers run: `nessus-report` (the app) and `updater` (a small sidecar that restarts the app on a newer image, see [Updating](#updating)). For Mini PC tuning and Tailscale Serve HTTPS, see [`docs/MINI_PC_DEPLOYMENT.md`](docs/MINI_PC_DEPLOYMENT.md).

## Updating

Every green build of `main` is published as `ghcr.io/angganovryanputra/nessus-report:latest`. Pick whichever way suits you; your data and `.env` are kept in all of them.

- **In the app (admin):** open *Settings › Updates* (`/settings/updates`). It shows the running version and commit, the channel you follow and the newest image GHCR serves for that tag (read from the image's labels, so it only offers an update once the image is published). **Update now** writes a backup (`data/backups/pre-update-<UTC>.zip`, newest 5 kept), then asks the updater to pull the new image and restart. The page reloads when the new commit answers `/healthz`. If the updater finds nothing newer it says so instead. It refuses while PDF jobs are pending or running unless you tick *update anyway*.
- **From a terminal:** `docker compose pull && docker compose up -d`
- **Channels:** `IMAGE_TAG=latest` follows every green build of `main`; `IMAGE_TAG=stable` follows version tags (`vX.Y.Z`) only; anything else (`sha-<7>`, `0.1.0`) pins that build and the Update button is disabled.
- **Rollback:** set `IMAGE_TAG=sha-<old7>` in `.env` and run `docker compose up -d`. Restore the pre-update backup only if the data needs it.

Older installs that were built locally with `--build` need a one-time migration. The full procedure, private repository setup and troubleshooting are in [`docs/UPDATING.md`](docs/UPDATING.md).

## Default credentials &amp; demo data

Under Docker Compose, a fresh install (empty `./data`) creates two accounts with **static default passwords**, so you can sign in straight after `docker compose up -d`:

| Role | Username | Default password | Capabilities |
| --- | --- | --- | --- |
| **Admin** | `admin` | `NessusAdmin#2026` | Full access: Settings, Users, Backup ZIP, Delete Client, Bulk Storage Cleanup |
| **Operator** | `operator` | `NessusOperator#2026` | Clients, Host Inventory, Requests, PDF/Excel/CSV generation &amp; exports |
| **Viewer** | *(optional)* | *(none)* | Read-only access; set `DEFAULT_VIEWER_USER` / `DEFAULT_VIEWER_PASSWORD` or create one under Settings › Users |

How it works:

- `docker-compose.yml` passes these defaults to the app whenever `DEFAULT_ADMIN_PASSWORD` / `DEFAULT_OPERATOR_PASSWORD` are empty in `.env`. Put your own values in `.env` to use them instead.
- Accounts are only created while no user exists. They never overwrite a password later, so an install that already has users keeps them.
- Outside Docker (plain `uvicorn`), nothing is seeded unless `.env` sets the passwords; the first visit then opens the one-time `/setup` wizard.

> [!WARNING]
> Everyone who has read this README knows these passwords. Change both after the first sign-in by clicking your username in the top-right bar (`/account/password`). Until you do, every page shows a red "still uses the default password" banner. Never expose an install that still uses them beyond `127.0.0.1` or your tailnet.

### Seed users &amp; synthetic demo scan locally

```sh
# 1. Seed users + synthetic 6-host demo client ("PT Contoh Nusantara", Cover D, ID)
python scripts/seed_demo.py --with-demo

# Or write a standalone .nessus file (10.0.0.11 - 10.0.0.40) for manual testing:
python scripts/make_demo_scan.py demo.nessus
```

Open `/login`, sign in as `admin` with the password the seed script printed (or the one in `.env`; under Docker the default is `NessusAdmin#2026`), open request `VA-2026-DEMO-01`, and test generating per-host PDFs, **Executive Summary PDF**, or **Export Excel (.xlsx)**.

## Using the app

1. **Settings (`/settings`, admin):** Set consultant organization name/logo (empty falls back to the built-in PGNCOM logo), manage users or reset passwords, configure Nessus REST API keys (`/settings/nessus`), download an online **Database &amp; Assets ZIP backup** (`/settings/backup`), and check for or apply updates (`/settings/updates`).
2. **Clients (`/clients`):** Configure brand colour, default cover (`A` to `I`), default report language (`EN`/`ID`), custom title/footer, document number pattern, and client IP-to-server-name Host Inventory.
3. **Requests (`/requests/new`):** Choose New Assessment or Retest, language override, cover override, optional cover colour override (colour picker; blank uses the client brand colour), and upload `.nessus` (up to 2 GB) or link a Nessus scan.
4. **Host Workbench (`/requests/{id}`):** Filter hosts, paste server names (`IP<TAB>Name`), quick-select by valid/critical/unnamed/CIDR, save names, **Generate selected**, **Retry failed**, **Cancel pending**, or download **Executive Summary PDF**, **ZIP**, **Excel (.xlsx)**, and **CSV**.
5. **Storage (`/storage`):** Inspect disk usage (`data/` vs volume) and archive old request artifacts (`admin` only for bulk cleanup) while preserving `Host.data_gz` in SQLite for future retests and exports.
6. **Security Command Center (`/overview`):** Three.js 3D view of clients and hosts by severity, with a fallback table when WebGL is unavailable. It honours reduced motion, has a Pause/Resume toggle, and reads only scalar host columns. Three.js is vendored under `web/static/vendor` (no CDN), so the strict CSP is unchanged. The dashboard (`/`) shows a smaller live 3D card of the same data.
7. **Theme:** The toggle at the bottom of the sidebar (top right on the sign-in page) switches Light/Dark and the choice is kept in the browser.
8. **Cover colour:** Per request in the form, or from the CLI with `--brand-color #RRGGBB`. Anything not matching `#RRGGBB` is rejected.

## What a report contains

<p align="center">
  <img src="docs/images/cover-a.png" alt="Cover A: Swiss Editorial" width="23%">
  <img src="docs/images/cover-b.png" alt="Cover B: Corporate Sidebar" width="23%">
  <img src="docs/images/cover-c.png" alt="Cover C: Full-Bleed Header" width="23%">
  <img src="docs/images/cover-d.png" alt="Cover D: PGNCOM Executive Dark Slate" width="23%">
</p>
<p align="center"><em>Covers A, B, C and D (PGNCOM Executive), localized in EN or ID. Covers E to I (Formal, Diagonal, Split panel, Executive Asymmetric, Cyber Dark Frame) have no screenshots yet.</em></p>

1. **Cover (A to I):** Branding masthead, assessment badge, Risk Posture pill, target host/IP/FQDN, severity breakdown, and document metadata.
2. **Document Control &amp; TOC:** Bilingual navigation links + PDF Outline bookmarks.
3. **Retest Comparison (retests only):** Overall verdict badge, SVG donut chart, before/after severity comparison, and per-finding status (`Fixed`, `Partially Fixed`, `Still Open`, `New`).
4. **Executive Summary &amp; SLA Policy:** Risk Posture Grade &amp; Index (0–100), Remediation SLA Tiers (`Immediate 72h`, `Crit 7d`, `High 30d`, `Med 90d`, `Low 180d`), Exploitability Indicators, Vulnerability Age, CVSS v3 distribution, and Quick-Win package consolidation.
5. **Findings Overview &amp; Details:** Grouped Critical/High findings with CVSS vector, VPR, EPSS, KEV badges, OS package/service evidence, and copy-paste remediation commands (`dnf`, `apt-get`, `zypper`).
6. **Appendices A–D:** Medium/Low findings summary, complete package/plugin index, full open ports/services inventory, and risk scoring methodology.

## Configuration

All settings live in `.env` (see [`.env.example`](.env.example)). "Default" is what the code uses when the key is missing; `.env.example` sets a few keys to recommended values instead, noted below.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | *(required)* | At least 32 characters; signs session cookies and encrypts stored Nessus API keys. `setup.sh` generates it. |
| `BIND_ADDR` | `127.0.0.1` | Compose only: host IP that port 8080 binds to (`127.0.0.1` with `tailscale serve`). |
| `DATA_DIR` | `/data` | Data directory inside the container (database, assets, output, backups). Compose maps it to `./data`; leave it as is. |
| `WORKERS` | `4` | Concurrent Chromium tabs in the shared lazy renderer (`2` for 8 GB, `4` for 16 to 32 GB). Allowed 1 to 16. |
| `MEM_LIMIT` | `6g` | Compose only: container RAM limit. |
| `CPU_LIMIT` | `6.0` | Compose only: container CPU limit. |
| `MAX_UPLOAD_MB` | `2048` | Largest `.nessus` upload in MB (1 to 2048). |
| `AUTO_DELETE_NESSUS` | `true` | Delete the raw `.nessus` after a successful import. |
| `RETENTION_DAYS` | `0` (`.env.example`: `60`) | Archive generated PDFs/ZIPs older than N days. `0` disables; the database keeps host data for retests either way. |
| `TMP_TTL_DAYS` | `7` (`.env.example`: `3`) | Remove leftover partial uploads and temp files older than N days (minimum 1). |
| `SESSION_HTTPS_ONLY` | `false` | Marks the session cookie `Secure`. Set `true` as soon as the app is served over HTTPS. |
| `DISPLAY_TZ` | `Asia/Jakarta` | IANA time zone for timestamps in the UI (stored values stay UTC). |
| `LOG_LEVEL` | `INFO` | Python log level. |
| `LOG_FORMAT` | `text` | `text` or `json` (one JSON object per line, for log collectors). |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Proxy addresses uvicorn trusts for `X-Forwarded-*` headers. Add your reverse proxy's IP if it is not on localhost. |
| `DEFAULT_ADMIN_USER`, `DEFAULT_ADMIN_PASSWORD` | empty (`.env.example`: `admin` and empty; Docker Compose falls back to `admin` / `NessusAdmin#2026`) | Admin account created on first boot while no user exists. |
| `DEFAULT_OPERATOR_USER`, `DEFAULT_OPERATOR_PASSWORD` | empty (`.env.example`: `operator` and empty; Docker Compose falls back to `operator` / `NessusOperator#2026`) | Operator account, same rules. |
| `DEFAULT_VIEWER_USER`, `DEFAULT_VIEWER_PASSWORD` | empty | Optional read-only account, same rules; `setup.sh` does not generate its password. |
| `NESSUS_URL`, `NESSUS_ACCESS_KEY`, `NESSUS_SECRET_KEY` | empty | Optional Nessus API connection. Values here take precedence over Settings › Nessus connection. |
| `NESSUS_VERIFY_TLS` | `false` | Verify the Nessus TLS certificate. |
| `IMAGE_TAG` | `latest` | Image tag compose pulls, and the channel Settings › Updates follows: `latest`, `stable`, or a pin such as `sha-<7>` or `0.1.0`. |
| `UPDATE_CHECK` | `true` | Let Settings › Updates ask GitHub for the newest build. `false` turns the check off (no outbound request). |
| `UPDATE_REPO` | `angganovryanputra/nessus-report` | GitHub repository the check reads. |
| `UPDATER_URL` | `http://updater:8080` | Where the app reaches the updater sidecar on the compose network. |
| `UPDATER_TOKEN` | *(required by compose)* | Bearer token shared by the app and the updater. `setup.sh` generates it; compose refuses to start if it is empty. |
| `GITHUB_TOKEN` | empty | Only for a private image: a token with `read:packages` so the update check can read the image on GHCR (the PAT you use for `docker login ghcr.io` works). |

Settings you should change on purpose:

- **`NESSUS_VERIFY_TLS=false`** exists because Nessus ships a self-signed certificate. Anyone on the path between this app and Nessus could then impersonate it and read the API keys. Set `true` once Nessus has a certificate this machine trusts, or when the scanner is not on a network you control.
- **`SESSION_HTTPS_ONLY=false`** keeps the cookie usable over plain HTTP on localhost or a trusted LAN. Over any real network, serve the app through TLS (Tailscale Serve, Caddy) and set it to `true`; otherwise the session cookie can be sent without encryption.
- **`/healthz` and the page footer** show the version and commit without signing in. This is deliberate (the update page and the release smoke test use it); it reveals which build you run, so keep the app off the public internet.

## Deployment and operations

### Online Backup &amp; Restore

- **In-UI (admin):** Open *Settings › Download backup (ZIP)* (`GET /settings/backup`) to download an online SQLite `.backup()` snapshot of `app.db` + `assets/`.
- **Scripts (scheduled or manual):**
  - Linux / macOS: `./scripts/backup.sh ./backups`
  - Windows PowerShell: `.\scripts\backup.ps1 -OutDir .\backups`

Before each in-app update the app also writes `data/backups/pre-update-<UTC>.zip` (newest 5 kept).

Keep `.env` alongside your backups — `SECRET_KEY` is required to decrypt saved Nessus API keys and verify existing sessions.

### Security

- Argon2id password hashing bounded via `_AUTH_SEM`, per-IP login failure rate limiting (25 / 300s), rotating session `_auth_tag` on password changes, CSRF protection on every unsafe route, and strict `Content-Security-Policy` (`script-src 'self'; style-src 'self'`).
- Admin-only RBAC on Settings, Online Backup, User management, Client deletion, and bulk Storage deletion.
- Spreadsheet formula neutralization (`=`, `+`, `-`, `@`, tab, CR prefixed with `'`) in all `.xlsx` and `.csv` exports.

## CI/CD

[![CI](https://github.com/angganovryanputra/nessus-report/actions/workflows/ci.yml/badge.svg)](https://github.com/angganovryanputra/nessus-report/actions/workflows/ci.yml)
[![Release](https://github.com/angganovryanputra/nessus-report/actions/workflows/release.yml/badge.svg)](https://github.com/angganovryanputra/nessus-report/actions/workflows/release.yml)

- **CI** (`.github/workflows/ci.yml`) runs on every push to `main` or `master` and on every pull request: `ruff check`, `pytest`, and `actionlint` on the workflow files.
- **Release** (`.github/workflows/release.yml`) runs after CI succeeds on a push to `main`. It builds the image, smoke-tests `/healthz`, then pushes `:latest` and `:sha-<7>`. Pushing a tag `vX.Y.Z` publishes `:X.Y.Z`, `:X.Y` and `:stable` instead; tags never move `latest`.
- Only tag commits that already passed CI on `main`: a tag push is smoke-tested but does not wait for CI.

Details, repository settings and how to cut a release: [`docs/CI_CD.md`](docs/CI_CD.md). Release history: [`CHANGELOG.md`](CHANGELOG.md).

## Design

```text
src/nessus_report/
  config.py            Environment settings (pydantic-settings)
  version.py           Build info (version, commit) baked into the image; served by /healthz and the footer
  logging_cfg.py       Logging setup (LOG_LEVEL, LOG_FORMAT)
  cli.py               `nessus-report generate` (--cover A..I, --brand-color #RRGGBB, --lang en|id)
  db/                  SQLAlchemy 2 models (deferred Host.data_gz), SQLite WAL + NVMe PRAGMAs
  engine/              Pure report domain & analytics (no DB/network I/O)
    models.py          Slotted Finding/HostData + compact ServiceItem ("svcs")
    parser.py          Streaming defusedxml parser
    validate.py        Reconciliation invariants prior to PDF generation
    grouping.py        OS package & plugin advisory grouping
    analytics.py       Risk Posture Grade, SLA tiers, quick-win consolidation, CVSS/age charts
    narratives.py      Bilingual EN/ID narrative generation
    retest.py          Initial vs. retest comparison (Fixed/Partial/Still Open/New)
    rollup.py          Multi-host portfolio aggregation for Executive Summary PDF & Excel
    render/            i18n.py (EN/ID), views.py, views_retest.py, views_rollup.py,
                       assets/pgncom-logo.png, Cover A to I templates, lazy PdfRenderer
  integrations/        Nessus REST client & 60s conditional scan watcher
  services/            ingest, generate (per-host + rollup PDF + ZIP), export (.xlsx/.csv),
                       clients, inventory, images, storage, users (seed + password rotation), secrets,
                       audit, telemetry, nessus_conn, host_select,
                       backup (online SQLite snapshot + ZIP, shared by the UI and updates),
                       updates (GitHub check, channels, updater call)
  worker/              Event-driven WorkerPool + cancel_pending / requeue_stale queue management
  web/                 FastAPI app, strict-CSP Jinja UI (_icons.html Lucide SVGs), static JS/CSS
.github/workflows/     ci.yml (ruff, pytest, actionlint), release.yml (GHCR image)
docker-compose.yml     app + updater sidecar, pulls from GHCR; docker-compose.dev.yml builds locally
```

## CLI

```sh
nessus-report generate scan.nessus --out reports/ \
    [--client-name TEXT] [--consultant-name TEXT] \
    [--cover A..I] [--brand-color "#RRGGBB"] [--lang en|id] \
    [--client-logo logo.png] [--consultant-logo logo.png] \
    [--hosts 10.0.0.1,10.0.0.2] [--names names.csv] \
    [--classification Confidential] [--workers 4]
```

Inside Docker: `docker compose exec -u pwuser nessus-report nessus-report generate /data/tmp/scan.nessus --out /data/tmp/out --cover D --lang id`.

## Development

```sh
uv venv .venv
uv pip install -e ".[dev]"
.\.venv\Scripts\playwright.exe install chromium   # Linux: .venv/bin/playwright install chromium
.\.venv\Scripts\pytest.exe -q                     # Linux: .venv/bin/pytest -q
```

Run locally with the seeded accounts:

```sh
.\.venv\Scripts\uvicorn.exe nessus_report.web.app:app_factory --factory --host 127.0.0.1 --port 8080
```

To run the container from your working tree instead of the published image: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build`.

Setup details, the branch and PR flow, and the code conventions are in [`CONTRIBUTING.md`](CONTRIBUTING.md). The December 2026 codebase review is in [`docs/REVIEW-2026-12.md`](docs/REVIEW-2026-12.md).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `SECRET_KEY must be at least 32 characters` | Run `./scripts/setup.sh` or set a 32+ char `SECRET_KEY` in `.env`. |
| Cannot sign in after fresh clone | Ensure `.env` has `DEFAULT_ADMIN_USER` / `DEFAULT_ADMIN_PASSWORD` or run `python scripts/seed_demo.py`, else visit `/setup` if DB has 0 users. |
| UI unreachable from LAN/tailnet | Keep `BIND_ADDR=127.0.0.1` and expose via `tailscale serve --bg http://127.0.0.1:8080`, or set `BIND_ADDR` to your Tailscale IP. |
| "Request metadata updated" yellow banner | You edited ticket/requester/cover/language after PDFs were built. Click **Generate selected** or re-download **Executive Summary PDF** to refresh. |
| `UPDATER_TOKEN is empty - run scripts/setup.sh` from `docker compose` | Run `./scripts/setup.sh`; it adds a token to the existing `.env` and keeps everything else. |
| Settings › Updates says the updater is unreachable or returns 401 | Both containers must read the same `.env`. Run `docker compose up -d` to recreate them; see [`docs/UPDATING.md`](docs/UPDATING.md). |
| Update button disabled, "Pinned to IMAGE_TAG=..." | You follow a fixed build. Set `IMAGE_TAG=latest` or `stable` in `.env` and run `docker compose up -d`. |
| "Cannot check right now" in Settings › Updates | The machine cannot reach `ghcr.io`, or the image is private and `GITHUB_TOKEN` is missing or lacks `read:packages`. Nothing else is affected; update from a terminal later. |
| "No newer image was available" after **Update now** | The updater found nothing newer to pull. A build that was just pushed may still be publishing, or its CI/Release run failed: check the repository's Actions tab, then try again. |
| Validation failed on a host | Finding counts do not match raw XML totals; host PDF is blocked to prevent inaccurate reports. Re-export `.nessus` from Nessus. |

## FAQ

**Does it work offline?**
Reports, imports and the web UI need no internet. Two things do: pulling a new image (registry access) and the update check (`ghcr.io`). Set `UPDATE_CHECK=false` to stop the check; Settings › Updates then says so instead of failing. Pulling Nessus scans needs a route to your Nessus server, not the internet.

**Can I run it from a private repository or image?**
Yes. Run `docker login ghcr.io` with a token that has `read:packages`, mount its `config.json` into the updater, and set `GITHUB_TOKEN` to a `read:packages` token (the same PAT is fine) for the update check. Steps are in [`docs/UPDATING.md`](docs/UPDATING.md).

**An update went wrong. How do I go back?**
Set `IMAGE_TAG=sha-<old7>` in `.env` (the commit is in the footer before the update, and in the audit log entry `update.apply`), then `docker compose up -d`. If the data needs restoring, run `docker compose down`, delete `data/app.db-wal` and `data/app.db-shm` if they exist, unzip the newest `data/backups/pre-update-*.zip` into `./data`, and start again.

**Where is my data?**
In `./data` next to `docker-compose.yml`: `app.db` (SQLite), `assets/` (logos), generated output, and `backups/`. Secrets live in `.env`. Back up both together, because `SECRET_KEY` decrypts the stored Nessus API keys.

**Does an update delete my data?**
No. Updating replaces the image only; `./data` and `.env` are mounted from the host. Each in-app update still writes a fresh ZIP backup first, and refuses to run if it cannot.

**Why does the updater hold the Docker socket?**
Restarting a container on a new image needs Docker access, and the app should not have it: a bug in the web app would then mean control of the host. Only the `updater` sidecar mounts `/var/run/docker.sock`. It publishes no port, only answers `POST /v1/update` with the bearer token, and touches only containers labelled for it. To opt out of in-app updates, pin `IMAGE_TAG` (for example a version or `sha-<7>`), which disables the Update button. Removing the `updater` service also works, and drops the `UPDATER_TOKEN` requirement because only that service references it, but the button then stays enabled and fails with "updater unreachable" after writing the backup.

**How do I change the report language?**
Per client under *Clients* (default language), or per request in the new-request form. Both `en` and `id` are available; the CLI takes `--lang en|id`. The UI language is a separate toggle at the bottom of the sidebar.

**Which cover should I use?**
Covers A to I differ in layout only; the findings are identical. Set a default per client and override it per request. The cover choice does not change the data.

## License

[MIT](LICENSE). Nessus and Tenable are trademarks of Tenable, Inc. This project is not affiliated with or endorsed by Tenable.
