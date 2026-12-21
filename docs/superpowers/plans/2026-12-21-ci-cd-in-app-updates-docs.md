# Codebase Review, Docs Overhaul & In-App Updates via CI/CD: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Review the codebase, rewrite the usage docs, and add a GitHub pipeline that publishes a Docker image on every green push to `main`. A running install can then update from Settings › Updates without a reinstall.

**Architecture:** GitHub Actions tests the code, then builds and pushes `ghcr.io/angganovryanputra/nessus-report` to GHCR with the version and commit baked in. The Mini PC compose file pulls that image instead of building it. An `updater` sidecar holds the Docker socket and exposes a token-protected HTTP API; the app (still non-root, no socket) checks GitHub for a newer commit, writes a backup, then asks the sidecar to pull and restart it.

**Tech Stack:** GitHub Actions (docker/metadata-action, build-push-action, GHCR), Docker Compose, a maintained Watchtower fork as the sidecar, FastAPI + httpx, pytest.

**Spec:** none. The user's request in this session is the spec, so rulings made without one are provisional.

## Global Constraints
- The app container never gets `/var/run/docker.sock`; only `updater` does, and `updater` publishes no host port.
- Channels: every green push to `main` gives `:latest` + `:sha-<7>`; a tag `vX.Y.Z` gives `:X.Y.Z`, `:X.Y` and `:stable`. Platform is `linux/amd64` only.
- New `.env` keys: `IMAGE_TAG=latest`, `UPDATE_CHECK=true`, `UPDATE_REPO=angganovryanputra/nessus-report`, `UPDATER_URL=http://updater:8080`, `UPDATER_TOKEN=` (setup.sh generates it), `GITHUB_TOKEN=` (only for a private repo).
- Updating is admin-only, CSRF-protected and audit-logged, and never runs without a fresh backup ZIP in `data/backups/`.
- Strict CSP stays: no inline script or style, so the update page's JS goes in `web/static/updates.js`.
- Docs are in English (README, docs/*) and both help pages (`help_en.html`, `help_id.html`) get the same sections.

## Review Focus
- GitHub unreachable (offline Mini PC): Updates shows "cannot check right now", and nothing else in the app slows down or fails. Test in Task 4.
- Update clicked while PDF jobs are running: refuse with 409 and list the active jobs, unless the admin ticks "update anyway" (stale jobs are requeued on boot). Test in Task 4.
- `UPDATER_TOKEN` empty or updater down: the button is disabled with a reason, and the app never calls the updater without a token. Test in Task 4.
- New image fails its healthcheck: the docs explain rolling back with `IMAGE_TAG=sha-<old>` + `docker compose up -d`, and the release job smoke-tests `/healthz` before pushing. Covered in Tasks 2 and 5.
- Every `Settings` field documented: a test checks that each field appears in `.env.example` and the README config list. Today the README is wrong about `retention_days` (0 in code vs "60") and `tmp_ttl_days` (7 vs "3"), and `default_viewer_*` is missing. Test in Task 5.

---

### Task 1: Codebase review + enforce lint in CI
**Files:** Create `docs/REVIEW-2026-12.md`; modify `.github/workflows/ci.yml`, plus the source files ruff flags.
- [ ] Run `ruff check`, `ruff format --check`, `mypy src` and `pytest -q`, then record the findings by severity in `docs/REVIEW-2026-12.md`. Already known: lint is `|| true`, the README's FAQ link is dead, the Design tree still says "Cover A/B/C/D", the version is never shown, and the config/doc drift above.
- [ ] Fix the ruff findings, remove `|| true`, and add an `actionlint` job (rhysd/actionlint) that checks every workflow.
- [ ] Fix Critical/Important findings only where each comes with a failing test first. Everything else stays listed in the review doc.
- [ ] Commit `chore: codebase review, enforce ruff and actionlint in CI`.

### Task 2: Build metadata + release workflow
**Files:** Create `src/nessus_report/version.py`, `.github/workflows/release.yml`, `tests/test_version.py`; modify `Dockerfile`, `web/app.py`, `templates/base.html`.
**Produces:** `get_build_info() -> BuildInfo(version: str, commit: str, built_at: str)`. It reads env `APP_VERSION`/`GIT_SHA`/`BUILD_DATE`, falls back to `importlib.metadata.version("nessus-report")` and `"dev"`, and is cached.
- [ ] Tests: the env values win, the fallback gives `commit == "dev"`, `/healthz` returns `{"status":"ok","version":…,"commit":…}`, and the footer shows `v<version> (<commit7>)`.
- [ ] Dockerfile: `ARG APP_VERSION GIT_SHA BUILD_DATE` → `ENV`, plus OCI labels (`org.opencontainers.image.source/revision/version`).
- [ ] release.yml runs on `workflow_run` of CI (success, branch main) and on `push: tags: v*.*.*`. It sets `permissions: packages: write`, uses GHA cache, and runs a smoke step (`docker run` → curl `/healthz`) before pushing.
- [ ] Commit `feat(ci): publish versioned image to GHCR`.

### Task 3: Pull-based compose + updater sidecar
**Files:** modify `docker-compose.yml`, `scripts/setup.sh`, `.env.example`; create `docker-compose.dev.yml`.
- [ ] App: `image: ghcr.io/angganovryanputra/nessus-report:${IMAGE_TAG:-latest}` and label `com.centurylinklabs.watchtower.enable=true`. The `build: .` line moves to `docker-compose.dev.yml`.
- [ ] `updater`: check with context7/web which Watchtower fork is maintained now (containrrr/watchtower is unmaintained). Configure label-enable, HTTP API update on, token from `UPDATER_TOKEN`, cleanup on, periodic polls off by default (manual from the app).
- [ ] setup.sh generates `UPDATER_TOKEN` the same way it generates `SECRET_KEY` (never overwrites one that exists).
- [ ] Verify: `docker compose config` is valid, and `docker compose -f docker-compose.yml -f docker-compose.dev.yml build` still works.
- [ ] Commit `feat(deploy): pull image from GHCR, add updater sidecar`.

### Task 4: Settings › Updates page
**Files:** Create `services/updates.py`, `templates/settings_updates.html`, `static/updates.js`, `tests/services/test_updates.py`, `tests/web/test_settings_updates.py`; modify `config.py`, `routes/settings.py`, `settings.html`, `web/i18n.py`.
**Produces:** `check_latest(settings, client: httpx.Client) -> UpdateStatus(current, latest_sha, latest_date, behind: bool, error: str|None)`, which compares `GIT_SHA` with GitHub `commits/main` (or `releases/latest` when `IMAGE_TAG=stable`). Also `trigger_update(settings, client) -> None`, which sends `POST {UPDATER_URL}/v1/update` with a Bearer token.
- [ ] Tests (httpx.MockTransport): behind/up to date, network error → `error` set and no exception, a 5 s timeout, the token never logged, non-admin gets 403, POST without CSRF is rejected, active jobs → 409, empty token → button disabled, success writes a backup ZIP + an audit row, then 202.
- [ ] Reuse the backup builder from `download_backup` (factor it out into `services/backup.py`; it does not write to disk today).
- [ ] updates.js polls `/healthz` every 3 s for up to 3 min and reloads when `commit` changes, otherwise shows a rollback hint.
- [ ] Commit `feat(settings): check for and apply updates from the app`.

### Task 5: Documentation overhaul
**Files:** modify `README.md`, `docs/MINI_PC_DEPLOYMENT.md`, `help_en.html`, `help_id.html`, `help_snippets.html`, `.env.example`; create `docs/UPDATING.md`, `docs/CI_CD.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `tests/test_docs_config.py`.
- [ ] Test: every `Settings` field name (upper-case) appears in `.env.example` and `README.md`; the help pages contain the `#updates` section in both languages.
- [ ] README: a new Quick start (pull image), Updating (in-app, CLI, pin/rollback), a CI/CD summary with status badges, the corrected config list incl. the new keys, a real FAQ, the refreshed Design tree (`worker/`, `version.py`, `services/updates.py`, covers A–I).
- [ ] UPDATING.md: one-time migration from `--build` installs, `docker login ghcr.io` with a `read:packages` PAT for a private repo, rollback, and what is kept (`./data`, `.env`).
- [ ] CI_CD.md: the job graph, tag naming, how to cut a release (`git tag vX.Y.Z && git push --tags`), required repo settings (Actions write to packages).
- [ ] Commit `docs: full usage, update and CI/CD documentation`.
