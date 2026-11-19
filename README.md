<h1 align="center">Nessus Report Generator</h1>

<p align="center">
  <strong>Turn Nessus scans into branded, per-host PDF vulnerability reports, in one self-hosted Docker container.</strong>
</p>

<p align="center">
  <a href="https://www.python.org/"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white"></a>
  <a href="https://fastapi.tiangolo.com/"><img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-web%20app-009688?logo=fastapi&logoColor=white"></a>
  <a href="https://playwright.dev/python/"><img alt="Playwright Chromium PDF" src="https://img.shields.io/badge/PDF-Playwright%20Chromium-2EAD33?logo=playwright&logoColor=white"></a>
  <a href="#quick-start-docker"><img alt="Docker Compose" src="https://img.shields.io/badge/deploy-Docker%20Compose-2496ED?logo=docker&logoColor=white"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-yellow"></a>
</p>

<p align="center">
  <img src="docs/images/cover-b.png" alt="Branded Nessus PDF report cover with client logo, server name, IP address and document number" width="32%">
  <img src="docs/images/report-page-1.png" alt="Nessus vulnerability report summary page with severity counts, exploitability indicators, vulnerability age and CVSS v3 distribution" width="32%">
  <img src="docs/images/report-page-4.png" alt="Nessus finding details page with VPR, CVSS, EPSS, exploit maturity and remediation for each finding" width="32%">
</p>

**Nessus Report Generator** is an open-source tool for penetration testers, VA teams and MSSPs that converts **Tenable Nessus** `.nessus` (XML) exports into **professional PDF vulnerability assessment reports, one per IP address**. Connect it to your Nessus scanner with API keys or upload an export, pick the hosts, and download every report as a ZIP. Each client gets its own logo, colours, cover page, report title, footer and document numbering, so one deployment serves all your clients.

Nessus's built-in exports are one long document per scan. Clients usually want **one report per server**, with their own branding, a readable executive summary and clear remediation steps. This tool produces exactly that, in seconds per host.

<table>
  <tr>
    <td width="50%"><img src="docs/images/request-hosts.png" alt="Host selection table with critical, high and medium counts per host, filters and validation status"></td>
    <td width="50%"><img src="docs/images/client-branding.png" alt="Client branding page with logo, brand colour, cover choice, report text and live cover preview"></td>
  </tr>
  <tr>
    <td align="center">Choose hosts: severity counts, filters, select by IP list</td>
    <td align="center">Per-client branding with a live cover preview</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/new-request.png" alt="New request form: pick a Nessus scan and a finished past run, or upload a .nessus file"></td>
    <td width="50%"><img src="docs/images/settings-nessus.png" alt="Nessus connection settings: paste or generate Nessus API keys and test the connection"></td>
  </tr>
  <tr>
    <td align="center">Pull scans and past runs straight from Nessus</td>
    <td align="center">Nessus API keys: paste, generate, test</td>
  </tr>
</table>

## Contents

- [Features](#features)
- [Quick start (Docker)](#quick-start-docker)
- [Try it with demo data](#try-it-with-demo-data)
- [Using the app](#using-the-app)
- [What a report contains](#what-a-report-contains)
- [Configuration](#configuration)
- [Deployment and operations](#deployment-and-operations)
- [Design](#design)
- [CLI](#cli)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [License](#license)

## Features

- **One PDF per IP address.** Every host in a Nessus scan becomes its own branded report, named `<IP>_<ServerName>.pdf`, ready to send.
- **Nessus API integration.** Paste Nessus API keys, or generate them from a Nessus login. Keys are encrypted at rest; a connection set in `.env` takes precedence.
- **Two ways to get a scan.** Pick a scan (and a finished past run) from Nessus, with search and folder/status filters, or upload a `.nessus` / `.xml` export of up to 2 GB.
- **Built for large scans.** A streaming parser imports a 165 MB, 177-host scan in about 45 seconds. Every host is validated before it can be reported.
- **Fast host selection.** Critical/high/medium counts per host, search and filters, select by a pasted list of IPs, ranges (`a-b`) or CIDR blocks; server names are remembered per client.
- **Multi-client branding.** Logo, brand colour, three cover designs, optional cover image, report title, footer, document-number pattern (`{year}`, `{ticket}`, `{ip}`, `{seq}`) and default classification, with a live cover preview.
- **Readable risk summary.** Severity counts, exploitability (public exploit, EPSS, CISA KEV, malware, Metasploit), vulnerability age, CVSS v3 distribution, remediation priorities, affected packages, exposed services and exploit maturity, each with a plain-language caption.
- **Retest reports.** Compare a host with the original assessment: remediated, remaining and new findings.
- **Self-hosted and private.** One Docker container, SQLite, no cloud service; scan data never leaves your machine.
- **Parallel PDF rendering** with progress, per-host regeneration, ZIP download, retention and storage housekeeping.
- **Built-in help** in English and Bahasa Indonesia at `/help`, plus a CLI for one-off runs.

## Quick start (Docker)

Requirements: an x86_64 Linux host with Docker Engine and the Compose plugin (Docker Desktop works too). About 3 GB of free disk for the image (2.7 GB, mostly Chromium) plus room for scans and PDFs.

```sh
git clone https://github.com/angganovryanputra/nessus-report.git && cd nessus-report
./scripts/setup.sh 100.64.0.5        # your Tailscale/LAN IP; omit to listen on 127.0.0.1 only
docker compose up -d --build
```

`scripts/setup.sh` creates `.env` from `.env.example`, generates a random `SECRET_KEY`, sets `BIND_ADDR` and creates `./data`. It never overwrites an existing key, so it is safe to run again.

Open `http://<BIND_ADDR>:8080/setup` and create the first account (it becomes the admin). `/setup` disappears once an account exists.

Check health at any time:

```sh
docker compose ps                          # STATUS shows (healthy)
curl -fsS http://<BIND_ADDR>:8080/healthz  # {"status":"ok"}
```

## Try it with demo data

No scan at hand? Generate a synthetic one (six made-up hosts on `10.0.0.0/24`):

```sh
python scripts/make_demo_scan.py demo.nessus
```

Then create a client, start a new request, upload `demo.nessus` and click **Generate selected**. The screenshots in this README were made this way.

## Using the app

The navigation has Requests, Clients, Storage, Help and, for admins, Settings.

### 1. Settings (admin)

- **Consultant profile.** The name and logo printed on every report. Without a name the default is *PT. PGAS Telekomunikasi Nusantara (PGNCOM)*.
- **Nessus connection.** Enter the server address (for example `https://nessus.local:8834`) and either:
  - paste an access key and secret key created in Nessus under *Settings › My Account › API Keys*, or
  - generate keys from a Nessus username and password. This **replaces that Nessus user's current API keys**, so use a dedicated Nessus account. The password is used once and never stored.

  Use **Test connection** to confirm. Only the last four characters of a saved key are shown again. Leave *Check the TLS certificate* off for Nessus's default self-signed certificate.
- **Users.** Add or remove accounts; admins can change settings.

### 2. Clients

Create one client per organisation you report for:

- **Identity:** name, logo (PNG or JPEG), brand colour.
- **Cover:** default cover A (IP as the headline), B (brand band) or C (header image), plus an optional header image for C. The preview on the edit page renders the saved settings with the same template as the PDF.
- **Report text:** report title (default *Vulnerability Assessment Report*), footer line shown on every page (default *&lt;classification&gt; — intended recipient only*), document-number pattern (default: the ticket number) and default classification.
- **Inventory:** IP-to-server-name list, edited in a table, pasted, or imported/exported as CSV. Names are filled in automatically on every new request for that client.

### 3. Create a request

*Requests › New request*: choose the client, a new assessment or a retest, and fill in ticket, requester, assessor, report date and classification (leave classification empty to use the client default). Then choose the scan source:

- **From Nessus:** search and filter the scan list, pick a scan and optionally an earlier finished run (useful as a retest baseline). A finished scan is imported right away; a running scan is linked and imported automatically when Nessus marks it completed.
- **Upload:** a `.nessus` or `.xml` export. In Nessus: open the scan, *Report › Nessus*.

### 4. Review hosts

After import the request page lists every host with its FQDN, OS, finding counts and validation result.

- Filter by search text (IP, FQDN or server name), minimum severity and validation.
- Tick hosts, or open **Select by IP list** and paste one entry per line (`10.0.4.11`, `10.0.4.20-10.0.4.29`, `10.0.7.0/28`). *Replace selection* selects exactly the matches and lists lines that matched nothing.
- Type server names in the table, or paste `IP<TAB>name` lines; they are saved to the client inventory too.

Hosts that fail validation are never reported, which stops a report with inconsistent numbers from being sent.

### 5. Generate and download

**Generate selected** queues one PDF per host. Progress updates live; failed hosts show their error and can be regenerated one by one. Download single PDFs or the whole request as a ZIP. Files are named `<IP>_<ServerName>.pdf` (`_Retest` is added for retests).

### 6. Retests

Create a request of kind *Retest* and choose the original request. Each host is matched to the original by IP; the report shows remediated, remaining and new findings. Hosts that were not in the original scan are marked out of initial scope.

### 7. Storage

Shows disk usage and lets you delete uploaded scans and generated files of old requests. `RETENTION_DAYS` can archive generated requests automatically.

## What a report contains

<p align="center">
  <img src="docs/images/cover-a.png" alt="Nessus report cover A: IP address as the headline with a severity strip" width="30%">
  <img src="docs/images/cover-b.png" alt="Nessus report cover B: client brand band with logo" width="30%">
  <img src="docs/images/cover-c.png" alt="Nessus report cover C: header image or brand pattern" width="30%">
</p>
<p align="center"><em>Covers A, B and C, coloured with each client's brand colour.</em></p>

1. **Cover** (A, B or C) with client and consultant logos, server name, IP, FQDN, date, document number and classification.
2. **Retest summary** (retests only): remediated, remaining and new findings compared with the original scan.
3. **Summary:** severity counts, vulnerability age, CVSS distribution, remediation priorities, affected packages, exposed services and exploit maturity, each with a short plain-language caption.
4. **Findings overview:** critical and high findings grouped (for example all advisories for one package), with counts and CVEs.
5. **Finding details:** description, affected ports or packages, evidence and remediation steps per group.
6. **Appendices:** medium and low findings, then every individual advisory with plugin ID, severity and port.

Page footers carry the client's footer line and page numbers. Fonts (Archivo, IBM Plex Mono) are embedded, so PDFs look the same everywhere.

## Configuration

All settings are environment variables, read from `.env` by Docker Compose. `.env.example` documents each one.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | *(required)* | At least 32 characters. Signs sessions and encrypts Nessus keys saved in the UI. Changing it logs everyone out and makes saved keys unreadable. |
| `BIND_ADDR` | `127.0.0.1` | Host address the web UI is published on. Use the Tailscale or LAN IP. Never `0.0.0.0` without TLS in front. |
| `WORKERS` | `4` | Parallel Chromium PDF workers. Lower it on hosts with little RAM. |
| `MAX_UPLOAD_MB` | `2048` | Largest `.nessus` upload. |
| `AUTO_DELETE_NESSUS` | `true` | Delete an uploaded scan once it has been imported. |
| `RETENTION_DAYS` | `0` | Archive generated requests older than N days (0 keeps everything). |
| `TMP_TTL_DAYS` | `7` | Remove leftover temporary files after N days. |
| `SESSION_HTTPS_ONLY` | `false` | Set `true` behind an HTTPS reverse proxy (Secure cookie). |
| `DISPLAY_TZ` | `Asia/Jakarta` | IANA time zone for times shown in the UI (stored in UTC). |
| `NESSUS_URL` | *(empty)* | Optional. When this and both keys are set, they override the UI connection. |
| `NESSUS_ACCESS_KEY`, `NESSUS_SECRET_KEY` | *(empty)* | Optional Nessus API keys (see above). |
| `NESSUS_VERIFY_TLS` | `false` | Verify the Nessus certificate. |
| `DATA_DIR` | `/data` | Data directory inside the container. Leave as is. |

After editing `.env`, apply it with `docker compose up -d`.

## Deployment and operations

### What runs where

```mermaid
flowchart LR
    browser[Browser] -->|HTTP :8080 on BIND_ADDR| app
    subgraph container[nessus-report container]
        entry[entrypoint.sh<br/>root: fix /data ownership] -->|setpriv to pwuser| app[uvicorn + FastAPI]
        app --> workers[PDF worker pool<br/>headless Chromium]
        app --> bg[Background jobs<br/>Nessus watcher, janitor, stale sweep]
    end
    app <--> db[(SQLite<br/>/data/app.db)]
    workers --> files[/data/output, uploads, assets/]
    bg <-->|REST API, X-ApiKeys| nessus[Nessus server :8834]
```

- The image is based on the official Playwright image (Ubuntu 24.04, Python 3.12, Chromium). `playwright` in `pyproject.toml` is pinned to the same version as the image tag; bump both together.
- The container starts as root only long enough for `docker/entrypoint.sh` to give `/data` to `pwuser` (uid 1001) when something there belongs to another user, then drops privileges. The app itself never runs as root. You do not need to `chown` the data folder.
- Compose caps memory at 12 GB, gives Chromium 1 GB of `/dev/shm`, restarts the container unless stopped, and health-checks `/healthz`.

### Data directory (`./data`)

| Path | Contents |
| --- | --- |
| `app.db` (+ `-wal`, `-shm`) | SQLite database: users, settings, clients, inventory, requests, hosts, reports. |
| `uploads/` | Uploaded or downloaded `.nessus` files until they are imported. |
| `output/<request>/` | Generated PDFs and ZIPs. |
| `assets/` | Logos and cover images. |
| `tmp/` | Upload spooling and temporary files (`TMPDIR` points here). |

### Network access

The app has no TLS of its own and is meant for a trusted network. The published port binds to `BIND_ADDR` only:

- **Tailscale (recommended):** set `BIND_ADDR` to the host's Tailscale IP (`tailscale ip -4`). The UI is then reachable from your tailnet and not from the LAN.
- **HTTPS reverse proxy:** keep `BIND_ADDR=127.0.0.1`, proxy to `127.0.0.1:8080` with Caddy or nginx, and set `SESSION_HTTPS_ONLY=true`.

### Update

```sh
git pull
docker compose up -d --build
```

Database columns added by new versions are created on start. Imports or reports interrupted by a restart are recovered automatically.

### Backup and restore

```sh
docker compose stop
tar czf nessus-report-backup-$(date +%F).tgz data .env
docker compose start
```

To restore, extract both into the project folder and run `docker compose up -d`. Keep `.env` with the backup: without the same `SECRET_KEY`, saved Nessus keys cannot be decrypted.

### Logs and shell

```sh
docker compose logs -f nessus-report
docker compose exec -u pwuser nessus-report nessus-report --help
```

Use `-u pwuser` for commands that write files, so `/data` stays owned by the app user.

### Security

- Passwords are hashed with Argon2. Sessions are signed cookies (12 hours). Every form carries a CSRF token.
- Strict security headers: CSP with no inline scripts, `X-Frame-Options: DENY`, `nosniff`. Only the cover preview may be framed, by the app itself, with scripts disabled.
- Nessus keys saved in the UI are encrypted with Fernet (key derived from `SECRET_KEY`) and never shown again. Nessus errors in the UI and logs never contain keys or passwords.
- Uploads are size-capped while streaming, checked for the Nessus format, and parsed with `defusedxml`. Logos are restricted to PNG and JPEG by content.
- Rotate any Nessus API key that has ever been pasted into a chat, ticket or log.

### Performance (reference)

Measured end to end through the web UI in this Docker image (`WORKERS=4`) on a Docker Desktop VM with about 7.7 GB RAM, using a real 165 MB scan of 177 hosts:

| Step | Wall time |
| --- | --- |
| Upload and import (165 MB, 177 hosts) | about 46 s |
| Generate all 177 PDFs | about 397 s (about 2.2 s per PDF) |

Container memory peaked around 1.1 GB.

## Design

### Request lifecycle

```mermaid
stateDiagram-v2
    [*] --> waiting_scan: linked to a running Nessus scan
    [*] --> importing: upload, or finished Nessus scan
    waiting_scan --> importing: watcher sees "completed"
    waiting_scan --> failed: scan canceled, aborted or stopped
    importing --> imported: parsed and validated
    importing --> failed: unreadable file
    imported --> generating: Generate selected
    generating --> generated: every report done or failed
    generated --> generating: regenerate
    generated --> archived: retention
```

Status changes are atomic `UPDATE … WHERE status = …` claims, so the Nessus watcher, the immediate import after creating a request and the web routes never process the same request twice.

### Modules

```
src/nessus_report/
  config.py            Settings from environment variables (pydantic-settings)
  cli.py               `nessus-report generate` (Typer)
  db/                  SQLAlchemy models, engine (SQLite WAL), additive start-up migrations
  engine/              Pure report logic, no I/O
    parser.py            Streaming .nessus parser -> HostData
    validate.py          Reconciles parsed counts; a host that fails is never reported
    grouping.py          Groups related findings (e.g. all advisories for one package)
    analytics.py         Summary figures for the charts
    narratives.py        Plain-language captions
    remediation.py       Remediation text per group and OS family
    retest.py            Original vs retest comparison
    render/              View models, Jinja templates, CSS, fonts, Playwright PDF renderer
  integrations/
    nessus.py            Nessus REST client: scans, folders, history, export, key generation
    watcher.py           Imports linked scans once Nessus reports them completed
  services/            Use cases shared by the web app and workers
    nessus_conn.py       Resolves the Nessus connection (env first, then encrypted DB setting)
    secrets.py           Fernet encryption keyed from SECRET_KEY
    ingest.py            File -> hosts in the database
    generate.py          Report context per host, queueing, ZIP, document numbers
    host_select.py       Severity counts, host filters, IP list/range/CIDR matching
    clients.py, inventory.py, images.py, storage.py, users.py
  worker/              Report queue and Chromium worker pool
  web/                 FastAPI app, routes, templates, static JS/CSS, auth, CSRF, body limits
```

The `engine` package has no database or network code: it takes parsed host data and returns view models and HTML, which keeps the report logic easy to test. Services own the database work; routes stay thin and call services.

### Key decisions

- **One container, SQLite, in-process workers.** The workload is one team on one machine; SQLite in WAL mode with short write transactions and a locked-write retry is enough, and there is no broker to run.
- **Playwright/Chromium for PDFs.** Reports are HTML and CSS, so the cover preview and the PDF come from the same templates.
- **Fixed templates, client data as input.** Covers and the report body ship with the app; clients change data (logo, colour, text, numbering), not templates. Uploading templates is deliberately not supported because it would allow server-side template injection.
- **Validation before rendering.** Each host's numbers are reconciled after parsing; a host that does not add up is flagged and skipped instead of producing a wrong report.
- **Nessus credentials:** environment first (unchanged for existing deployments), otherwise encrypted in the database and editable in the UI.

Design records: [`docs/superpowers/specs/`](docs/superpowers/specs/) (original design and ADR-002) and the implementation plans in [`docs/superpowers/plans/`](docs/superpowers/plans/).

## CLI

Generate reports without the web app, for example on a laptop:

```sh
nessus-report generate scan.nessus --out reports/ \
    [--client-name TEXT] [--consultant-name TEXT] [--cover A|B|C] \
    [--client-logo logo.png] [--consultant-logo logo.png] \
    [--hosts 10.0.0.1,10.0.0.2] [--names names.csv] [--workers N]
```

`names.csv` has the columns `ip,name` (header row optional). Exit code 1: a host failed validation and no PDF was written for it. Exit code 2: the file could not be parsed.

Inside the container: `docker compose exec -u pwuser nessus-report nessus-report generate /data/tmp/scan.nessus --out /data/tmp/out`.

## Development

Python 3.12 or newer.

```sh
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"          # Windows: .venv\Scripts\python
.venv/bin/python -m playwright install chromium
.venv/bin/python -m pytest
```

Run the web app locally:

```sh
SECRET_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(48))") DATA_DIR=./data \
  .venv/bin/uvicorn nessus_report.web.app:app_factory --factory --port 8080
```

### Golden tests

Golden tests check computed figures against a real scan. The scan and its expected values are client data, so they live outside the repository; never commit them. Put `scan.expected.json` next to the fixture and set:

```sh
NESSUS_GOLDEN_FIXTURE=/path/to/scan.nessus NESSUS_GOLDEN_EXPECTED=/path/to/scan.expected.json .venv/bin/python -m pytest
```

Without them those tests are skipped. `NESSUS_GOLDEN_EXPECTED` defaults to the fixture path with `.expected.json` in place of `.nessus`.

### Conventions

- New database columns go in `_ADDED_COLUMNS` in `db/session.py`; `create_all` does not alter existing tables.
- No inline scripts or `on*=` attributes in templates; behaviour lives in `web/static/*.js` (the CSP blocks inline code).
- Shell scripts keep LF line endings (`.gitattributes`), because they run inside the Linux image.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Container exits with `SECRET_KEY must be at least 32 characters` | `.env` has no key. Run `./scripts/setup.sh`, then `docker compose up -d`. |
| `DATA_DIR /data is not writable` | The container was started with a non-root user override. Remove it, or run `sudo chown -R 1001:1001 data`. |
| UI not reachable from another machine | `BIND_ADDR` is `127.0.0.1`. Set it to the host's Tailscale or LAN IP and run `docker compose up -d`. |
| "Nessus could not be reached" / "Nessus rejected the username or password" | Check the address and port in *Settings › Nessus connection* and run *Test connection*. With a self-signed certificate keep TLS checking off. |
| "The saved keys can't be read because SECRET_KEY changed" | Enter the Nessus keys again, or restore the previous `.env`. |
| A host shows "Validation failed" | Its parsed counts do not reconcile, so it is skipped on purpose; the reason is shown on the request page. Re-export the scan from Nessus and import it again. |
| PDF generation is slow or the host runs out of memory | Lower `WORKERS` in `.env`. |

## FAQ

**How do I convert a Nessus `.nessus` file to PDF?**
Upload the export (in Nessus: open the scan, *Report › Nessus*) on *Requests › New request*, select the hosts and click *Generate selected*. You get one PDF per IP address, or all of them as a ZIP. From the command line: `nessus-report generate scan.nessus --out reports/`.

**Can it download scans from Nessus automatically?**
Yes. Add the Nessus address and API keys under *Settings › Nessus connection*, then pick a scan on the new-request form. Finished scans are imported right away; running scans are imported as soon as Nessus marks them completed.

**Which Tenable products does it work with?**
It talks to the Nessus REST API (`/scans`, `/scans/{id}/export`) with `X-ApiKeys`, as provided by Nessus Professional and Nessus Manager. Any `.nessus` (v2) export can also be uploaded by hand.

**Can I brand reports for different clients?**
Yes. Each client has its own logo, brand colour, cover design, report title, footer, document-number pattern and default classification. The consultant name and logo are set once in Settings.

**Is my scan data sent anywhere?**
No. Everything runs in your own container: the database, uploads and PDFs stay in `./data`. The only outbound connection is to your Nessus server, if you configure one.

**How long does it take?**
About 2 seconds per PDF with 4 workers: a 177-host scan imports in under a minute and renders in about 7 minutes. See [Performance](#performance-reference).

**Can I customise the report template?**
Covers A, B and C and the report body ship with the app; per client you change data (logo, colour, text, numbering), not templates. To change the layout itself, edit the Jinja templates under `src/nessus_report/engine/render/templates/` and rebuild the image.

## License

[MIT](LICENSE). Nessus and Tenable are trademarks of Tenable, Inc. This project is not affiliated with or endorsed by Tenable.
