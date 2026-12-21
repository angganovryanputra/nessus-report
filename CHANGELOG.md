# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- UI revamp. A left sidebar replaces the top bar (Work: Dashboard, Clients, 3D Overview; System: Storage, Settings, Help) with the account, theme and language controls at its foot; below 1024px it becomes an off-canvas drawer (Escape closes it and focus returns to the menu button). The dashboard opens with a four-step workflow lane (Import scan, Review hosts, Generate reports, Ready to deliver) linking the requests at each step, and each request page shows a progress rail plus a metadata list. Settings pages share a tab bar (General, Nessus Connection, Audit Log, Updates). New split sign-in and setup pages with a pure-CSS scan animation that stops under `prefers-reduced-motion`. Layouts checked at 1440, 820 and 390px in light and dark themes.
- Easier day-to-day workflow: styled file pickers (click or drag a file onto a drop area), flash messages as toasts that dismiss themselves, clickable request rows and workflow-lane cards, copy buttons for the ticket number and host IPs, keyboard shortcuts (press `?` for the list), a next-step card on every request page that names the action to take (read-only users see who it is waiting for), and a first-run checklist on an empty dashboard.
- IBM Plex Sans (400/500/600) and IBM Plex Mono (400) are self-hosted under `static/fonts/` with their OFL licence; `.woff2` is served as `font/woff2`.
- Static default accounts under Docker Compose: a fresh install signs in as `admin` / `NessusAdmin#2026` or `operator` / `NessusOperator#2026` unless `.env` sets other passwords. A red banner on every page asks the user to change a default password until they do. `scripts/setup.sh` no longer generates random seed passwords.
- App logo: the shield-and-report mark is shown in the topbar, as the browser favicon and touch icon, and at the top of the README.
- CI enforces `ruff check` (the `|| true` is gone) and lints the workflow files with `actionlint`.
- Release workflow: after CI succeeds on `main`, the image is built, smoke-tested on `/healthz` and pushed to `ghcr.io/angganovryanputra/nessus-report` as `sha-<7>`, and as `latest` while that commit is still the tip of `main` (main builds run one at a time, so `latest` never goes backwards). A tag `vX.Y.Z` publishes `X.Y.Z`, `X.Y` and `stable`; prerelease tags (`vX.Y.Z-rc.N`) publish only their own tag.
- Version and commit are baked into the image, returned by `/healthz` and shown in the footer as `v<version> (<sha7>)`.
- `docker-compose.yml` pulls the image (`IMAGE_TAG`, default `latest`) and adds an `updater` sidecar (Watchtower, token-protected HTTP API, label-scoped, no published port). `docker-compose.dev.yml` builds locally.
- Settings › Updates: shows the running build, channel and the image GHCR serves for that channel (read from its OCI labels; `GITHUB_TOKEN` is a `read:packages` token for a private image), and applies an update after writing `data/backups/pre-update-<UTC>.zip`. It refuses while PDF jobs run unless forced, records `update.apply` / `update.no_change` / `update.failed` audit events, says "No newer image was available" when the updater pulled nothing, calls the updater without any proxy, and works offline ("cannot check right now").
- New settings: `IMAGE_TAG`, `UPDATE_CHECK`, `UPDATE_REPO`, `UPDATER_URL`, `UPDATER_TOKEN`, `GITHUB_TOKEN`. `scripts/setup.sh` generates `UPDATER_TOKEN`.
- Documentation: rewritten README (quick start, updating, CI/CD, configuration, FAQ), `docs/UPDATING.md`, `docs/CI_CD.md`, `CONTRIBUTING.md`, `docs/REVIEW-2026-12.md`, and an Updates section in both help pages.
- `tests/test_docs_config.py` checks that every setting is documented and README links resolve.

### Changed

- Error pages show `Error <code>` and no longer repeat the title as the detail.
- Backup snapshot and ZIP logic moved into `services/backup` and is shared by the backup download and the pre-update backup.
- Compose no longer builds the image by default; run `docker compose pull && docker compose up -d`. Existing `--build` installs migrate once, see `docs/UPDATING.md`.
- `docker compose` refuses to start with an empty `UPDATER_TOKEN`.
- README corrected: `RETENTION_DAYS` and `TMP_TTL_DAYS` code defaults (0 and 7), `DEFAULT_VIEWER_*`, `LOG_*`, `FORWARDED_ALLOW_IPS`, `DATA_DIR`, covers A to I.

## [0.1.0]

First tracked version, summarizing the existing features.

- Nessus `.nessus` upload or direct Nessus API sync to per-host PDF reports and a consolidated Executive Roll-Up PDF.
- Nine cover designs (A to I), per-client branding, custom document numbers, English and Bahasa Indonesia reports.
- Excel and CSV remediation trackers with formula-injection protection.
- Retest comparison (Fixed, Partially Fixed, Still Open, New).
- Web UI with RBAC (admin, operator, viewer), CSRF, strict CSP, audit log, password rotation, online backup ZIP, storage cleanup and a 3D overview.
- `nessus-report generate` CLI.
- Single-container Docker deployment with a shared lazy Chromium renderer and SQLite WAL storage.

[Unreleased]: https://github.com/angganovryanputra/nessus-report/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/angganovryanputra/nessus-report/releases/tag/v0.1.0
