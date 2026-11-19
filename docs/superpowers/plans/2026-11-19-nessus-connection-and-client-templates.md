# Nessus connection, scan picker, host filters and per-client report text: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Configure Nessus from the UI (paste or generate API keys), pick scans and past runs comfortably, narrow and select hosts quickly, and let each client set its report title, footer, document number and classification, with a cover preview. The consultant stays persistent: `PT. PGAS Telekomunikasi Nusantara (PGNCOM)`.

**Architecture:** A small connection service resolves Nessus credentials (environment first, then encrypted DB setting) and every Nessus caller goes through it. New client columns and one host column are added through the existing `_ADDED_COLUMNS` migration. UI stays server-rendered Jinja with behaviour in static JS (CSP forbids inline scripts).

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy 2 on SQLite, Jinja2, httpx, Playwright, pytest; new: `cryptography` (Fernet).

**Spec:** `docs/superpowers/specs/2026-11-19-nessus-connection-and-client-templates.md` (ADR-002; decisions D1–D5).

## Global Constraints

- Run tests with `.venv/Scripts/python -m pytest` from the repo root; the full suite must stay green after every task.
- New columns go in `_ADDED_COLUMNS` in `src/nessus_report/db/session.py` (create_all does not alter tables).
- No inline `<script>` or `on*=` attributes: behaviour lives in `src/nessus_report/web/static/*.js` (CSP).
- Every POST form includes the CSRF token the same way existing templates do; tests obtain it with `webhelpers.csrf()`.
- Settings routes are admin-only (`require_admin`); other routes `require_user`.
- Nessus error messages and logs never contain keys, passwords or session tokens.
- UI copy: English, sentence case, exact strings from the spec where it gives them.
- Commit messages end with: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`

## Review Focus

1. Stored keys after `SECRET_KEY` changes: page must say so and the app must treat Nessus as not configured, never crash (Task 1 test `test_decrypt_with_other_key_returns_none`, Task 3 test `test_page_reports_unreadable_keys`).
2. Environment and DB both set: environment must win everywhere, including the watcher (Task 1 test `test_env_wins_over_db`).
3. IP list with blanks, duplicates, IPv6, reversed range `b-a`, and a host whose IP field is a hostname: no crash; unparseable lines listed back (Task 5 tests).
4. Doc-number pattern with unknown placeholder or stray brace: rejected on save, never a `KeyError` at render time (Task 6 test `test_pattern_rejects_unknown_placeholder`).
5. Generate-keys call where Nessus returns 401 or no `accessKey`: clear message, nothing saved, password absent from the message (Task 2 tests).

---

### Task 1: Encrypted Nessus connection service; every caller uses it

**Files:**
- Create: `src/nessus_report/services/secrets.py`, `src/nessus_report/services/nessus_conn.py`
- Modify: `pyproject.toml` (add `"cryptography"` to dependencies), `src/nessus_report/web/app.py:49-70,126-128`, `src/nessus_report/web/routes/requests.py:66-95,321`, `src/nessus_report/integrations/watcher.py` (signature unchanged)
- Test: `tests/services/test_nessus_conn.py`, adjust `tests/web/test_requests.py` only where they set `settings.nessus_*`

**Interfaces:**
- Produces:
  - `secrets.encrypt(settings: Settings, plaintext: str) -> str` and `secrets.decrypt(settings: Settings, token: str) -> str | None` (None on `InvalidToken`). Fernet key = `base64.urlsafe_b64encode(hashlib.sha256(settings.secret_key.encode()).digest())`.
  - `@dataclass(frozen=True) class NessusConn: url: str; access_key: str; secret_key: str; verify: bool; source: Literal["env", "db"]`
  - `SETTING_KEY = "nessus_connection"`
  - `resolve_conn(session: Session, settings: Settings) -> NessusConn | None`
  - `conn_status(session, settings) -> Literal["env", "db", "unreadable", "none"]`
  - `save_conn(session, settings, url: str, access_key: str, secret_key: str, verify: bool) -> None` (no commit)
  - `clear_conn(session) -> None` (no commit)
  - `key_hint(session, settings) -> str | None` (last 4 chars of the access key, or None)
  - `open_client(conn: NessusConn, transport: httpx.BaseTransport | None = None) -> NessusClient`

- [ ] **Step 1: Write failing tests** in `tests/services/test_nessus_conn.py` (use the existing `session` fixture from `tests/conftest.py`; build `Settings(secret_key=KEY, data_dir=tmp_path)`):
```python
def test_roundtrip_db(session, settings):
    save_conn(session, settings, "https://n:8834/", "AK1234", "SK5678", True); session.commit()
    c = resolve_conn(session, settings)
    assert (c.url, c.access_key, c.secret_key, c.verify, c.source) == ("https://n:8834", "AK1234", "SK5678", True, "db")
    raw = session.get(Setting, SETTING_KEY).value
    assert "AK1234" not in json.dumps(raw) and "SK5678" not in json.dumps(raw)
    assert key_hint(session, settings) == "1234"

def test_env_wins_over_db(session, settings):
    save_conn(session, settings, "https://db", "A", "S", False); session.commit()
    env = settings.model_copy(update={"nessus_url": "https://env", "nessus_access_key": "EA", "nessus_secret_key": "ES"})
    assert resolve_conn(session, env).source == "env" and resolve_conn(session, env).url == "https://env"

def test_decrypt_with_other_key_returns_none(session, settings):
    save_conn(session, settings, "https://n", "A", "S", False); session.commit()
    other = settings.model_copy(update={"secret_key": "another-secret-key-0123456789abcdef"})
    assert resolve_conn(session, other) is None
    assert conn_status(session, other) == "unreadable"

def test_none_when_unset(session, settings):
    assert resolve_conn(session, settings) is None and conn_status(session, settings) == "none"

def test_clear(session, settings):
    save_conn(session, settings, "https://n", "A", "S", False); clear_conn(session); session.commit()
    assert resolve_conn(session, settings) is None
```
- [ ] **Step 2: Run** `.venv/Scripts/python -m pytest tests/services/test_nessus_conn.py -v` — expect ImportError.
- [ ] **Step 3: Implement** `secrets.py` and `nessus_conn.py` with the interfaces above. `save_conn` strips a trailing `/` from the URL. Install the dependency: `.venv/Scripts/python -m pip install cryptography`.
- [ ] **Step 4: Rewire callers.**
  - `web/app.py`: delete `nessus_configured`; always schedule the watcher task; `_watch_tick(settings, factory)` opens a session, calls `resolve_conn`, returns if None, else `with open_client(conn) as client: watch_once(session, settings, client)`.
  - `web/routes/requests.py`: replace `_nessus_ok(settings)` and `_list_scans(settings)` with versions taking `(session, settings)` that use `resolve_conn`/`open_client`; the "Nessus is not connected" form error is unchanged.
  - Existing tests that set `nessus_url`/keys on `Settings` keep working because env wins.
- [ ] **Step 5: Run** the full suite — expect PASS.
- [ ] **Step 6: Commit** `feat(nessus): encrypted connection settings resolved from env or DB`.

---

### Task 2: NessusClient: folders, history, history export, key generation

**Files:**
- Modify: `src/nessus_report/integrations/nessus.py`
- Test: `tests/integrations/test_nessus.py` (use the existing `httpx.MockTransport` pattern)

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class FolderInfo: id: int; name: str`
  - `@dataclass(frozen=True) class RunInfo: history_id: int; status: str; finished: datetime` (from `last_modification_date`, UTC)
  - `NessusClient.list_folders() -> list[FolderInfo]` (`GET /folders`, key `folders`)
  - `NessusClient.scan_history(scan_id: int) -> list[RunInfo]` (`GET /scans/{id}`, key `history`; newest first; missing/null → `[]`)
  - `NessusClient.export_nessus(scan_id, dest, poll=5.0, timeout=1800, history_id: int | None = None)`; when set, the export POST carries query param `history_id`.
  - `generate_api_keys(base_url: str, username: str, password: str, verify: bool = False, transport: httpx.BaseTransport | None = None) -> tuple[str, str]` (module-level function).
  - `NessusAuthError(NessusError)` for 401/403 on `POST /session`, message exactly `"Nessus rejected the username or password."`

- [ ] **Step 1: Write failing tests:**
  - `test_list_folders` → `[FolderInfo(3, "My Scans")]` from `{"folders": [{"id": 3, "name": "My Scans"}]}`.
  - `test_scan_history_newest_first` → two runs returned sorted by `finished` descending; `test_scan_history_missing` → `[]` for `{"history": None}`.
  - `test_export_with_history_id` → the handler asserts `request.url.params["history_id"] == "77"` on the export POST.
  - `test_generate_api_keys`: handler checks `POST /session` JSON `{"username": "u", "password": "p"}` → `{"token": "T"}`; `PUT /session/keys` has header `X-Cookie: token=T` → `{"accessKey": "A", "secretKey": "S"}`; `DELETE /session` is called; result `("A", "S")`.
  - `test_generate_api_keys_rejected`: 401 on `/session` → `NessusAuthError`, `"p" not in str(err)` and `"T" not in str(err)`.
  - `test_generate_api_keys_missing_keys`: `/session/keys` returns `{}` → `NessusError` with message `"Nessus did not return API keys."`.
- [ ] **Step 2: Run** `.venv/Scripts/python -m pytest tests/integrations/test_nessus.py -v` — new tests fail.
- [ ] **Step 3: Implement.** `generate_api_keys` uses its own short-lived `httpx.Client`; the `DELETE /session` logout is best-effort (errors ignored) and runs in `finally` once a token exists. Reuse `_json`-style error mapping so messages carry method, path and status only.
- [ ] **Step 4: Run** the file — PASS; then the full suite.
- [ ] **Step 5: Commit** `feat(nessus): folders, scan history, history export, API key generation`.

---

### Task 3: Settings › Nessus connection page; docs

**Files:**
- Create: `src/nessus_report/web/templates/settings_nessus.html`
- Modify: `src/nessus_report/web/routes/settings.py`, `src/nessus_report/web/templates/settings.html` (link to the new page), `src/nessus_report/web/templates/help_en.html`, `help_id.html` (API key section: keys can now be set in Settings; `.env` wins; changing `SECRET_KEY` requires re-entering keys), `README.md` (Configuration section, same three facts), `.env.example` (comment that `NESSUS_*` are optional when set in the UI)
- Test: `tests/web/test_settings_nessus.py`

**Interfaces:**
- Consumes: Task 1 `resolve_conn`, `conn_status`, `save_conn`, `clear_conn`, `key_hint`, `open_client`, `NessusConn`; Task 2 `generate_api_keys`, `NessusAuthError`, `NessusError`.
- Produces routes (admin only): `GET /settings/nessus`; `POST /settings/nessus` (fields `url`, `access_key`, `secret_key`, `verify_tls`); `POST /settings/nessus/test`; `POST /settings/nessus/generate` (fields `url`, `username`, `password`, `verify_tls`); `POST /settings/nessus/remove`. Module-level hook `settings.KEYGEN = generate_api_keys` and `settings.CLIENT_FACTORY = open_client` so tests monkeypatch them.

Behaviour and exact copy:
- Saving with blank `access_key`/`secret_key` while keys exist keeps the stored ones (so the URL or TLS flag can change alone). Blank keys with none stored → 400 "Enter both the access key and the secret key."
- URL must start with `https://` or `http://` → else 400 "Enter the Nessus address, for example https://nessus.local:8834."
- Success flashes "Nessus connection saved." Remove flashes "Nessus keys removed."
- Test: success flash "Connected. {n} scans visible."; failure renders 400 with "Nessus could not be reached: {error}".
- Generate: success flash "API keys generated and saved."; the warning text from spec D1 is always visible on that form; `NessusAuthError` → 400 with its message.
- `conn_status == "env"`: fields rendered read-only with the note "Set in .env. Change it there and restart the app." and POST /settings/nessus returns 400 "The connection is set in .env."
- `conn_status == "unreadable"`: page shows "The saved keys can't be read because SECRET_KEY changed. Enter the keys again."

- [ ] **Step 1: Write failing tests** (use `admin` fixture and `csrf()`):
  - `test_requires_admin` (a non-admin user gets 403, matching how `/settings` behaves today).
  - `test_save_and_hint`: POST keys `AK00001234`/`SK…` → 303; page shows `1234` and never shows `AK00001234`.
  - `test_blank_keys_keep_existing`: save, then POST only a new URL → `resolve_conn(...).access_key` unchanged and URL updated.
  - `test_rejects_bad_url`.
  - `test_test_connection_ok` and `test_test_connection_error` with `CLIENT_FACTORY` monkeypatched to a client over `httpx.MockTransport`.
  - `test_generate_saves_keys` (KEYGEN monkeypatched to return `("GA0009", "GS")`) and `test_generate_rejected_shows_message` (KEYGEN raises `NessusAuthError`; response body lacks the password value).
  - `test_env_read_only`: app built with `nessus_url`/keys in `Settings` → page contains "Set in .env." and POST returns 400.
  - `test_page_reports_unreadable_keys`: save with one app, then build a second app with a different `secret_key` on the same `data_dir` → page shows the SECRET_KEY message.
  - `test_remove`.
- [ ] **Step 2: Run** the new file — FAIL.
- [ ] **Step 3: Implement** routes and template following `settings.html` styling (existing CSS classes only, plus small additions in `app.css` if needed). Two forms on the page: "Paste API keys" and "Generate from Nessus login" (shown as two sections; no JS tabs needed).
- [ ] **Step 4: Run** the new file, then the full suite (the Help tests in `tests/web/test_help.py` must still pass).
- [ ] **Step 5: Commit** `feat(settings): Nessus connection page with key test and generation`.

---

### Task 4: Scan picker with filters, run history and immediate import

**Files:**
- Modify: `src/nessus_report/db/models.py` (`Request.nessus_history_id: Mapped[int | None]`), `src/nessus_report/db/session.py` (`("requests", "nessus_history_id", "INTEGER")` in `_ADDED_COLUMNS`), `src/nessus_report/integrations/watcher.py`, `src/nessus_report/web/routes/requests.py` (create flow + new JSON route), `src/nessus_report/web/templates/request_form.html`, `src/nessus_report/web/static/request.js`
- Test: `tests/integrations/test_nessus.py` (watcher), `tests/web/test_requests.py`

**Interfaces:**
- Consumes: Task 1 `resolve_conn`, `open_client`; Task 2 `list_folders`, `scan_history`, `export_nessus(history_id=...)`, `RunInfo`.
- Produces: `GET /nessus/scans/{scan_id}/history` (require_user) → `{"runs": [{"history_id": int, "status": str, "finished": "<DISPLAY_TZ formatted>"}]}` or 503 `{"error": "Nessus is not connected."}`; form field `nessus_history_id`; `watch_once` unchanged signature.

- [ ] **Step 1: Write failing tests:**
  - `test_watch_once_history_ignores_scan_status`: request with `nessus_scan_id=5, nessus_history_id=77`, scan status `running` → export called with `history_id=77` and request ingested.
  - `test_watch_once_without_history_still_waits` (status `running`, no history id → not exported).
  - `test_history_endpoint` (route returns the runs from a fake client via a monkeypatched `CLIENT_FACTORY`-style hook in `requests.py`, named `requests.CLIENT_FACTORY`).
  - `test_create_scan_request_stores_history_and_kicks_import`: POST with `source=scan`, `nessus_scan_id=5`, `nessus_history_id=77` → request row has 77; monkeypatch `requests.run_import_pass` to record calls and assert it was scheduled once.
  - `test_form_lists_scans_with_folder_and_status_data`: rows carry `data-folder="3"`, `data-status="completed"`, `data-search` (lowercased scan name).
- [ ] **Step 2: Run** those tests — FAIL.
- [ ] **Step 3: Implement.**
  - `watch_once`: a waiting request with `nessus_history_id` is exported with that id regardless of the scan's listed status (dead-status check still applies only to requests without a history id).
  - `run_import_pass(factory: sessionmaker, settings: Settings) -> None` in `requests.py`: resolves the connection in its own session and calls `watch_once`; the create route adds it as a background task when `source == "scan"`.
  - Form: table of scans (radio `nessus_scan_id`), search input, folder select (from `list_folders`, plus "All folders"), status select (Any, Completed, Running); a "Run" select `nessus_history_id` with option "Latest" (empty value) filled by `request.js` from the history endpoint when a scan is picked. Folder listing failure is not fatal: show all scans without the folder filter.
  - Flash after creation: "Request created. A finished scan is imported now; a running scan is imported when Nessus marks it completed."
- [ ] **Step 4: Run** the full suite — PASS.
- [ ] **Step 5: Commit** `feat(requests): scan picker with filters, past runs and immediate import`.

---

### Task 5: Host table: severity counts, filters, select by IP list

**Files:**
- Create: `src/nessus_report/services/host_select.py`
- Modify: `src/nessus_report/db/models.py` (`Host.sev_counts: Mapped[Any] = mapped_column(JSON, nullable=True)`), `src/nessus_report/db/session.py` (`("hosts", "sev_counts", "JSON")`), `src/nessus_report/services/ingest.py` (fill at import), `src/nessus_report/web/routes/requests.py` (`_detail` filters + new route), `src/nessus_report/web/templates/request_detail.html`
- Test: `tests/services/test_host_select.py`, `tests/services/test_ingest.py`, `tests/web/test_requests.py`

**Interfaces:**
- Produces:
  - `severity_counts(hd: HostData) -> dict[str, int]` in `host_select.py`: keys `"4"`, `"3"`, `"2"` counting `Finding.severity`.
  - `parse_ip_spec(text: str) -> tuple[list[ipaddress.IPv4Network | ipaddress.IPv6Network], list[str]]` → networks and the lines that could not be parsed (blank lines ignored; `a-b` with `a > b` is an error line; ranges via `ipaddress.summarize_address_range`; CIDR with `strict=False`).
  - `match_hosts(hosts: Iterable[Host], networks) -> set[int]` (host ids whose `ip` parses and lies in any network; non-IP host values never match).
  - `filter_hosts(hosts: list[Host], q: str, min_sev: int | None, valid: str | None) -> list[Host]`
  - Route `POST /requests/{request_id}/hosts/select-ips` field `ips` → sets `Host.selected` to exactly the matches, commits, flashes "Selected {n} hosts." plus, if any, "These lines matched no host or could not be read: {comma-separated}" and redirects to the detail page.

- [ ] **Step 1: Write failing tests:**
```python
def test_parse_ip_spec_mixed():
    nets, bad = parse_ip_spec("10.0.0.1\n\n10.0.0.5-10.0.0.7\n10.0.1.0/30\nfe80::1\nnot-an-ip\n10.0.0.9-10.0.0.8")
    assert bad == ["not-an-ip", "10.0.0.9-10.0.0.8"]
    assert ipaddress.ip_address("10.0.0.6") in nets[1] or any(ipaddress.ip_address("10.0.0.6") in n for n in nets)

def test_match_hosts_ignores_hostname_ips(): ...  # Host(ip="web01") never matches; Host(ip="10.0.0.6") matches the range above
def test_filter_hosts_q_case_insensitive_on_fqdn_and_server_name(): ...
def test_filter_hosts_min_sev_uses_counts_and_skips_unknown(): ...  # sev_counts None never passes a min_sev filter
def test_filter_hosts_valid(): ...
```
  - `test_ingest_stores_sev_counts` in `tests/services/test_ingest.py` (a host with findings of severity 4, 3, 3, 0 → `{"4": 1, "3": 2, "2": 0}`).
  - `test_select_ips_replaces_selection` and `test_select_ips_reports_unmatched` in `tests/web/test_requests.py`.
  - `test_detail_filters_and_selected_count`: GET `/requests/{id}?q=10.0.0.2` shows only that row and "1 of 2 hosts selected" counts all hosts.
- [ ] **Step 2: Run** them — FAIL.
- [ ] **Step 3: Implement.** Detail page: filter form (GET) with `q`, `min_sev` (Any severity / At least one critical / At least one high), `valid` (All hosts / Passed only / Failed only); Crit/High/Med columns showing "–" for `None`; "N of M hosts selected" line; collapsible "Select by IP list" form (`<details>`), textarea label "Paste IPs, ranges (a-b) or CIDR, one per line", button "Replace selection". Saving names from a filtered view only touches the visible rows (current `save_hosts` behaviour already keys by submitted ids — keep it).
- [ ] **Step 4: Run** the full suite — PASS.
- [ ] **Step 5: Commit** `feat(hosts): severity counts, filters and select by IP list`.

---

### Task 6: Per-client report text; persistent consultant default

**Files:**
- Modify: `src/nessus_report/db/models.py` (Client: `report_title`, `footer_text`, `doc_number_pattern`, `default_classification`, all `String` nullable, lengths from spec D4), `src/nessus_report/db/session.py` (four `_ADDED_COLUMNS` entries, DDL `VARCHAR(n)`), `src/nessus_report/services/clients.py` (validation), `src/nessus_report/web/routes/clients.py`, `src/nessus_report/web/templates/client_form.html`, `src/nessus_report/engine/render/context.py`, `src/nessus_report/engine/render/views.py:411-414`, `src/nessus_report/services/generate.py:131-158`, `src/nessus_report/web/routes/requests.py` (classification default), `src/nessus_report/web/templates/settings.html` (placeholder)
- Test: `tests/services/test_clients.py` (create if absent), `tests/engine/test_render_html.py`, `tests/services/test_generate.py`, `tests/web/test_clients.py`, `tests/web/test_requests.py`

**Interfaces:**
- Produces:
  - `ReportContext` gains `report_title: str | None = None` and `footer_text: str | None = None` (keyword defaults so CLI and tests keep working). `CONSULTANT_DEFAULT = "PT. PGAS Telekomunikasi Nusantara (PGNCOM)"` stays in `engine/render/context.py` as the fallback (CLI and `build_context_for_host` already use it).
  - `DOC_PLACEHOLDERS = ("year", "ticket", "ip", "seq")` and `format_doc_number(pattern: str | None, ticket: str, ip: str, report_date: date, seq: int) -> str` in `services/clients.py` (None/blank pattern → `ticket`; `{seq}` → `f"{seq:03d}"`).
  - `validate_doc_pattern(pattern: str) -> str | None` returns an error message or None, using `string.Formatter().parse`; any field name not in `DOC_PLACEHOLDERS`, a format spec, a conversion, or a parse `ValueError` → `"Use only {year}, {ticket}, {ip} and {seq} in the document number pattern."`
  - `build_view`: `title = (ctx.report_title or "Vulnerability Assessment Report") + (" (Retest)" if retest else "")`; `footer = ctx.footer_text or f"{ctx.classification} — intended recipient only"`.

- [ ] **Step 1: Write failing tests:**
  - `test_format_doc_number`: `("EXC/{year}/{ticket}/{ip}/{seq}", "T-9", "10.0.0.1", date(2026,11,19), 7)` → `"EXC/2026/T-9/10.0.0.1/007"`; `(None, "T-9", …)` → `"T-9"`.
  - `test_pattern_rejects_unknown_placeholder` for `"{client}"`, `"{year:04}"`, `"{"`; accepts `"VA-{year}-{seq}"`.
  - `test_view_uses_client_title_and_footer` and `test_view_defaults_unchanged` in `test_render_html.py`.
  - `test_context_uses_client_fields`: client with pattern `"X-{seq}"` → second host by id gets `doc_number == "X-002"`; title/footer passed through; no consultant setting → `consultant_name == "PT. PGAS Telekomunikasi Nusantara (PGNCOM)"`; setting `consultant_name="Other Firm"` → `"Other Firm"`.
  - `test_client_form_saves_report_text` and `test_client_form_rejects_bad_pattern` (400 with the message above).
  - `test_new_request_prefills_client_classification`: client `default_classification="Restricted"`, GET `/requests/new?client_id=…` shows `Restricted`; POST with blank classification stores `Restricted`.
  - `test_settings_shows_consultant_default_placeholder` (Settings page contains `placeholder="PT. PGAS Telekomunikasi Nusantara (PGNCOM)"`).
- [ ] **Step 2: Run** them — FAIL.
- [ ] **Step 3: Implement.** `seq` = 1-based index of the host among `select(Host.id).where(Host.request_id == …).order_by(Host.id)`. Blank client classification falls back to "Confidential" as today. Client form gets a "Report text" section with the four fields and hints (placeholders list under the pattern field).
- [ ] **Step 4: Run** the full suite — PASS (golden tests stay skipped without the fixture).
- [ ] **Step 5: Commit** `feat(clients): per-client report title, footer, doc number and classification`.

---

### Task 7: Cover preview on the client page

**Files:**
- Create: `src/nessus_report/engine/render/templates/cover_preview.html.j2`
- Modify: `src/nessus_report/engine/render/html.py` (new function), `src/nessus_report/web/routes/clients.py` (route), `src/nessus_report/web/app.py` (allow the per-route header override), `src/nessus_report/web/templates/client_form.html` (iframe, shown only when editing an existing client), new `src/nessus_report/web/static/client.js` (reload iframe on cover change), `pyproject.toml` package-data already covers `templates/*.j2`
- Test: `tests/engine/test_render_html.py`, `tests/web/test_clients.py`

**Interfaces:**
- Consumes: Task 6 `ReportContext.report_title`/`footer_text`, client fields.
- Produces:
  - `render_cover_preview_html(ctx: ReportContext) -> str` — same fonts/CSS as `render_report_html`, body contains only the chosen cover (`covers/{a,b,c}.html.j2` via the existing view).
  - `sample_context(client: Client, consultant_name: str, consultant_logo: str | None, client_logo: str | None, cover_image: str | None, cover: str) -> ReportContext` in `services/generate.py`, using the sample host from spec D5 (IP `10.0.0.10`, server name `SAMPLE-01`, FQDN `sample01.example.internal`, OS `Linux`, no findings), report date today, doc number from the client pattern with ticket `"TICKET"` and seq 1.
  - `GET /clients/{client_id}/cover-preview?cover=A|B|C` (require_user; invalid cover → client default) returning HTML with headers `X-Frame-Options: SAMEORIGIN` and a CSP equal to the app's but with `frame-ancestors 'self'`.

- [ ] **Step 1: Write failing tests:**
  - `test_cover_preview_html_contains_only_cover`: output contains `cover-b` and `10.0.0.10`, and not the summary section class used by `summary.html.j2`.
  - `test_cover_preview_route_headers`: 200, `x-frame-options == "SAMEORIGIN"`, `"frame-ancestors 'self'"` in CSP; other routes still send `DENY`.
  - `test_cover_preview_uses_client_title` (client `report_title="Pentest Summary"` appears).
  - `test_cover_preview_requires_login`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.** In `web/app.py`, the security-header middleware only sets each header when the response does not already carry it, so the route's own headers win. Iframe: `title="Cover preview"`, A4 aspect ratio via CSS, caption "Preview of the saved settings. Save to update it."
- [ ] **Step 4: Run** the full suite — PASS.
- [ ] **Step 5: Commit** `feat(clients): cover preview rendered with the PDF template`.

---

## Final verification (after Task 7)

- [ ] `.venv/Scripts/python -m pytest` — all pass (golden tests skipped).
- [ ] Lint: `ruff check src tests --select F,E9,B,PLE --ignore B008` — clean.
- [ ] Grep for leftovers: `git grep -n "nessus_configured\|TODO\|test.skip\|\.only(" -- src tests` — no hits.
