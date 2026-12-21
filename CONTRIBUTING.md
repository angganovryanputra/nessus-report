# Contributing

## Dev setup

```sh
uv venv .venv
uv pip install -e ".[dev]"
.\.venv\Scripts\playwright.exe install chromium   # Linux: .venv/bin/playwright install chromium
```

Run the app locally (seed accounts come from `.env`, or use the `/setup` wizard):

```sh
.\.venv\Scripts\uvicorn.exe nessus_report.web.app:app_factory --factory --host 127.0.0.1 --port 8080
```

To run the container from your working tree instead of the published image:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

## Checks

CI runs the same three checks; run them before you push:

```sh
.\.venv\Scripts\pytest.exe -q                      # Linux: .venv/bin/pytest -q
.\.venv\Scripts\ruff.exe check src tests scripts   # Linux: .venv/bin/ruff check src tests scripts
actionlint                                         # only when you touched .github/workflows
```

`ruff check` must be clean; it is enforced in CI. `ruff format` and `mypy` are not enforced. See [`docs/REVIEW-2026-12.md`](docs/REVIEW-2026-12.md) for the current state.

## Branch and PR flow

1. Branch from `main` (`feat/...`, `fix/...`, `docs/...`).
2. Keep commits focused; use Conventional Commit style prefixes as in the history (`feat(settings): ...`, `fix(deploy): ...`, `docs: ...`).
3. Open a pull request against `main`. CI must be green.
4. Merging to `main` publishes `:latest` automatically, so only merge what you would let a Mini PC update to. Releases are tags, see [`docs/CI_CD.md`](docs/CI_CD.md).
5. Add a line to `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) for anything a user would notice.

Commit attribution lines (Co-Authored-By) are not required.

## Conventions

- Additive SQLite schema columns live in `_ADDED_COLUMNS` in [session.py](src/nessus_report/db/session.py).
- Zero inline `<script>` or `style=""` in Web UI templates (enforced by strict CSP); icons use [\_icons.html](src/nessus_report/web/templates/_icons.html).
- Keep LF line endings on shell scripts (`.gitattributes`).
- A new setting goes in `config.py`, `.env.example` and the README Configuration table; `tests/test_docs_config.py` fails otherwise.
- Help pages exist in English and Bahasa Indonesia (`help_en.html`, `help_id.html`) with the same section ids; change both.
- Docs are English. No real client names, IPs or credentials in the repo; use placeholders.
- Do not give the app container the Docker socket. Only the `updater` service has it.
