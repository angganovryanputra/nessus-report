# International Covers, Custom Colors, Three.js 3D Dashboard & Modern UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add two international-standard PDF cover templates (`H` and `I`) with per-request custom cover colors, build a dedicated Three.js 3D Security Command Center at `/overview` with a live 3D risk widget on `/`, modernize the UI/UX with a Light/Dark hybrid theme, and merge all verified changes to local `main`.

**Architecture:** Extend the existing Jinja2/Playwright PDF cover system (`covers.py`, `covers/*.html.j2`, `report.css`) and SQLite/FastAPI `Request` model with `cover_color` override and live preview. Vendor `three@0.187.0` ESM modules locally under `web/static/vendor/` to preserve strict `script-src 'self'` CSP, backed by a lightweight metadata-only `/api/overview` telemetry endpoint and modular Three.js canvases (`overview.js`, `dashboard_widget.js`). Refresh `base.html`, `app.css`, `app.js`, and `web/i18n.py` with a persisted Light/Dark hybrid design while keeping existing EN/ID tests and routes intact.

**Tech Stack:** Python 3.13, FastAPI, Jinja2, SQLAlchemy 2 + SQLite, Playwright Chromium, Three.js `0.187.0` (ES Modules + `OrbitControls`), CSS Custom Properties, pytest, Ruff.

**Spec:** `docs/superpowers/specs/2026-12-19-covers-threejs-ui-design.md`

## Global Constraints

- **Strict CSP:** Keep `script-src 'self'; style-src 'self'` in `src/nessus_report/web/app.py` `_SECURITY_HEADERS`; zero inline `<script>` or `<style>` in web pages, zero external CDN URLs, zero `innerHTML` with untrusted strings.
- **No external URLs in PDFs:** `PdfRenderer` blocks non-local network schemes; covers `H` and `I` must use only inline CSS/data URIs and `vars(v)` CSS custom properties.
- **Custom color format:** Validated strictly against `^#[0-9A-Fa-f]{6}$` (uppercase or hex accepted; blank means inherit client `brand_color` / `DEFAULT_BRAND`).
- **Indonesian house style:** Entries in `src/nessus_report/web/i18n.py` `ID` must not contain `\bper\s` (enforced by `tests/web/test_ui_i18n.py::test_catalog_has_no_per_wording`).
- **Performance:** `/api/overview` and `/overview` must never undefer `Host.data_gz` BLOBs; read only indexed/scalar columns (`Host.sev_counts`, `ip`, `fqdn`, `server_name`, `os`, `validation_ok`).
- **Accessibility & WebGL resilience:** Three.js canvases must honor `prefers-reduced-motion: reduce`, provide a Pause/Resume toggle, resize via `ResizeObserver` (`renderer.setSize(w, h, false)`), dispose GPU resources on rebuild/teardown, and fall back gracefully if WebGL is unavailable.
- **Local merge only:** Merge verified branch into local `main`; do not push `main` to `origin`.

## Review Focus

- **Empty or legacy SQLite DB missing `requests.cover_color`:** Existing `.db` files upgraded on startup must receive `ALTER TABLE requests ADD COLUMN cover_color VARCHAR(20)` idempotently via `init_db`, and `cover_color = None` must fall back cleanly to `client.brand_color`.
- **Invalid hex color on request form, cover-preview query, or CLI `--brand-color`:** Malformed strings (`red`, `#12345`, `#GGGGGG`, trailing newline) must return HTTP 400 (or `typer.BadParameter` on CLI) rather than injecting CSS into `style="..."`.
- **Unauthenticated or Viewer-role access to `/overview` and `/api/overview`:** Unauthenticated requests must redirect to `/login` (303) or return 401/303 via `require_user`; `viewer`, `operator`, and `admin` roles can view `/overview` and `/api/overview`.
- **Empty database or 0-host requests on `/overview` and `/`:** `/api/overview` must return zeroed KPIs and empty `clients`/`nodes` arrays without division-by-zero errors, and `overview.js` / `dashboard_widget.js` must render an empty-state scene/message cleanly.
- **Packaging & cache-busting for nested `static/vendor/*` files:** Both `pyproject.toml` package-data and `templating.py::_asset_version()` must include files inside `web/static/vendor/` so Docker/wheel installs serve Three.js without 404s.

---

### Task 1: International Cover Templates `H` & `I` + Custom Cover Color Override

**Files:**
- Modify: `src/nessus_report/engine/render/covers.py`
- Create: `src/nessus_report/engine/render/templates/covers/h.html.j2`
- Create: `src/nessus_report/engine/render/templates/covers/i.html.j2`
- Modify: `src/nessus_report/engine/render/templates/report.css`
- Modify: `src/nessus_report/db/models.py`
- Modify: `src/nessus_report/db/session.py`
- Modify: `src/nessus_report/services/clients.py`
- Modify: `src/nessus_report/services/generate.py`
- Modify: `src/nessus_report/web/routes/clients.py`
- Modify: `src/nessus_report/web/routes/requests.py`
- Modify: `src/nessus_report/web/templates/request_form.html`
- Modify: `src/nessus_report/web/static/client.js`
- Modify: `src/nessus_report/web/static/request.js`
- Modify: `src/nessus_report/web/i18n.py`
- Modify: `src/nessus_report/cli.py`
- Test: `tests/engine/test_render_html.py`, `tests/web/test_clients.py`, `tests/web/test_requests.py`, `tests/services/test_generate.py`, `tests/test_cli.py`

**Interfaces:**
- Consumes: `covers/_parts.html.j2` macros (`vars`, `title_cls`, `target`, `findings`, `parties`, `classification`), `partials/_macros.html.j2` (`logo`), `BRAND_COLOR` regex (`^#[0-9A-Fa-f]{6}$`).
- Produces:
  - `COVER_LIST` containing `"H"` (`Executive Asymmetric`, `uses_image=False`) and `"I"` (`Cyber Dark Frame`, `uses_image=True`).
  - `Request.cover_color: Mapped[str | None]` and DB migration `("requests", "cover_color", "VARCHAR(20)")`.
  - `validate_hex_color(value: str | None) -> str | None` in `src/nessus_report/services/clients.py`.
  - `sample_context(..., brand_color: str | None = None)` in `src/nessus_report/services/generate.py`.
  - `GET /clients/{client_id}/cover-preview?cover=H&lang=en&color=%23112233`.
  - CLI `generate(..., brand_color: str = DEFAULT_BRAND)`.

- [ ] **Step 1: Write the failing tests for covers `H` & `I`, per-request `cover_color`, `cover-preview?color=`, and CLI `--brand-color`**

Add tests to:
1. `tests/engine/test_render_html.py`: extend `test_cover_variants` assertions for `H` (`class="cover cover-h `, `cv-issuer`, `cv-recipient`) and `I` (`class="cover cover-i `, `cv-dark`, custom `--brand:#AB12CD`) and check both `consultant` logo appears before `client` logo in DOM order for `H` and `I`.
2. `tests/web/test_clients.py`: `test_cover_preview_accepts_valid_color_and_rejects_bad_color` asserting `/clients/{id}/cover-preview?cover=H&color=%23112233` renders `#112233` in HTML while `?color=bad` falls back safely to client color without injecting `bad`.
3. `tests/web/test_requests.py`: `test_request_cover_color_override_and_validation` testing creating/updating a request with valid `cover_color="#1A2B3C"` stores it, blank resets to `None`, and invalid `cover_color="notacolor"` returns HTTP 400.
4. `tests/services/test_generate.py`: `test_request_cover_color_overrides_client_brand_color` asserting `build_context_for_host` and `build_rollup_context` pick `request.cover_color` over `client.brand_color`.
5. `tests/test_cli.py`: `test_generate_accepts_brand_color_and_rejects_invalid` asserting `--brand-color #224466` succeeds and `--brand-color invalid` exits non-zero.

- [ ] **Step 2: Run the targeted tests to verify they fail**

Run: `.venv\Scripts\python.exe -m pytest tests/engine/test_render_html.py tests/web/test_clients.py tests/web/test_requests.py tests/services/test_generate.py tests/test_cli.py -k "cover or brand_color" -v`
Expected: FAIL (covers `H`/`I` missing, `Request.cover_color` not defined, `--brand-color` unknown option).

- [ ] **Step 3: Add Cover `H` & `I` definitions, templates, and A4 CSS**

1. In `src/nessus_report/engine/render/covers.py`, append to `COVER_LIST`:
   - `Cover("H", "Executive Asymmetric", "Asimetris Eksekutif", "International layout: assessor header, asymmetric brand column, and dedicated Prepared For client card.", "Tata letak standar internasional: header konsultan, kolom brand asimetris, dan kartu Klien khusus.")`
   - `Cover("I", "Cyber Dark Frame", "Bingkai Gelap Siber", "Dark framed canvas with optional cover image, issuer header, and elevated client & risk cards.", "Kanvas gelap berbingkai dengan foto cover opsional, header penerbit, serta kartu klien dan risiko.", uses_image=True)`
2. Create `src/nessus_report/engine/render/templates/covers/h.html.j2` and `i.html.j2`:
   - Both render `<div class="cover cover-h cv cv-h" style="{{ vars(v) }}">` (and `cover-i cv cv-i cv-dark`).
   - Top header places `logo(v.consultant_logo, ctx.consultant_name, "consultant")` on the left (issuer) and `classification(ctx)` on the right (international report standard).
   - Dedicated `.cv-recipient` ("Prepared For") card/block showcases `logo(v.client_logo, ctx.client_name, "client")` (wrapped in `.cv-tile` on dark cover `I`) alongside `ctx.client_name`.
   - Include `target(ctx, v)`, `findings(ctx, v)`, `parties(ctx, v)`, `covers/_docmeta.html.j2`, and `v.footer`.
3. Add `.cv-h` and `.cv-i` rules to `src/nessus_report/engine/render/templates/report.css` within exact `210mm x 297mm` cover bounds using `--brand`, `--deep`, `--on`, `--bink`, `--btint`, `--bwash`.

- [ ] **Step 4: Implement `Request.cover_color`, validation, live preview color, i18n, and CLI `--brand-color`**

1. `src/nessus_report/db/models.py`: add `cover_color: Mapped[str | None] = mapped_column(String(20))` on `Request`.
2. `src/nessus_report/db/session.py`: append `("requests", "cover_color", "VARCHAR(20)")` to `_ADDED_COLUMNS`.
3. `src/nessus_report/services/clients.py`: add `validate_hex_color(value: str | None) -> str | None` returning uppercased `#RRGGBB` or `None` if blank, raising `ClientFormError` on invalid non-empty value (and reuse `BRAND_COLOR.fullmatch` inside `validate_client`).
4. `src/nessus_report/services/generate.py`:
   - `build_context_for_host`: `brand_color=request.cover_color or client.brand_color or DEFAULT_BRAND`.
   - `build_rollup_context`: `brand_color=request.cover_color or client.brand_color or DEFAULT_BRAND`.
   - `sample_context(..., brand_color: str | None = None)`: use `brand_color or client.brand_color or DEFAULT_BRAND`.
5. `src/nessus_report/web/routes/clients.py`: accept `color: str = ""` on `GET /clients/{client_id}/cover-preview`, validate with `BRAND_COLOR.fullmatch(color.strip())` (ignore invalid without erroring), pass `brand_color` to `sample_context`.
6. `src/nessus_report/web/routes/requests.py` + `templates/request_form.html` + `static/request.js` + `static/client.js` + `web/i18n.py`:
   - Update `Meta`, `_validate_meta`, `new_request`, `create_request`, `edit_request`, `update_request` to handle `cover_color: str = Form("")`.
   - Add color picker + hex input + `"Use client default"` button in `request_form.html` wired in `request.js`.
   - Pass `&color=...` in `client.js` `refreshPreview()` and listen on `#brand_color` / `#brand_color_picker`.
   - Add EN/ID strings in `web/i18n.py` (no `\bper\s` in `ID`).
7. `src/nessus_report/cli.py`: add `--brand-color` option (default `DEFAULT_BRAND`), validate with `BRAND_COLOR.fullmatch`, pass to `ctx_kw`.

- [ ] **Step 5: Run tests to verify all pass, then commit**

Run: `.venv\Scripts\python.exe -m pytest tests/engine/test_render_html.py tests/web/test_clients.py tests/web/test_requests.py tests/services/test_generate.py tests/test_cli.py tests/web/test_ui_i18n.py -v`
Expected: PASS.
Commit:
```bash
git add src/ tests/
git commit -m "feat(covers): add international covers H & I and custom request cover colors"
```

---

### Task 2: Vendor Three.js `0.187.0` & Build Telemetry API (`/api/overview`)

**Files:**
- Create: `src/nessus_report/web/static/vendor/three.module.min.js`
- Create: `src/nessus_report/web/static/vendor/three.core.min.js` (if imported by `three.module.min.js`)
- Create: `src/nessus_report/web/static/vendor/OrbitControls.js`
- Create: `src/nessus_report/web/static/vendor/LICENSE`
- Modify: `pyproject.toml`
- Modify: `src/nessus_report/web/templating.py`
- Create: `src/nessus_report/services/telemetry.py`
- Modify: `src/nessus_report/web/routes/requests.py`
- Test: `tests/services/test_telemetry.py`
- Test: `tests/web/test_overview.py`

**Interfaces:**
- Consumes: `Client`, `Request`, `Host` ORM models (`Host.sev_counts`, `Host.ip`, `Host.fqdn`, `Host.server_name`, `Host.os`, `Host.validation_ok`), `require_user`, `get_session`.
- Produces:
  - `build_overview_telemetry(session: Session, client_id: int | None = None, status: str | None = None, max_nodes: int = 150) -> dict[str, Any]` in `src/nessus_report/services/telemetry.py`.
  - `GET /api/overview` returning JSONResponse with `kpis`, `clients`, `nodes`, `filters`.
  - Static assets under `/static/vendor/*` included in `_asset_version()` (`rglob("*")`) and `pyproject.toml`.

- [ ] **Step 1: Write the failing tests for `build_overview_telemetry` and `GET /api/overview`**

In `tests/services/test_telemetry.py` and `tests/web/test_overview.py`:
1. `test_empty_db_returns_zeroed_telemetry`: empty DB returns `kpis` all `0`, `clients == []`, `nodes == []`.
2. `test_telemetry_aggregates_without_loading_data_gz`: seed 2 clients, 2 requests, 3 hosts with `sev_counts={"4": 2, "3": 1, "2": 3}` and `data_gz=b"corrupt-if-decompressed"`; assert `build_overview_telemetry` succeeds, sums `critical=2`, `high=1`, `medium=3`, computes `0 <= risk_index <= 100`, and caps `nodes` when `max_nodes=2` while keeping full KPIs.
3. `test_api_overview_requires_auth_and_filters_by_client_and_status`: unauthenticated `GET /api/overview` redirects/denies; authenticated `GET /api/overview?client_id=<id>&status=generated` filters `nodes` and `kpis` accurately.
4. `test_vendored_threejs_assets_served_under_strict_csp`: `GET /static/vendor/three.module.min.js` and `GET /static/vendor/OrbitControls.js` return `200`, and `OrbitControls.js` imports `'./three.module.min.js'` (no bare `'three'` specifier).

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv\Scripts\python.exe -m pytest tests/services/test_telemetry.py tests/web/test_overview.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'nessus_report.services.telemetry'`).

- [ ] **Step 3: Vendor `three@0.187.0` ESM files and update packaging/cache-busting**

1. In a temporary scratch directory outside `src/`, run `npm pack three@0.187.0` (or `npm install --no-save three@0.187.0` in temp), extract:
   - `build/three.module.min.js` (and `build/three.core.min.js` if `three.module.min.js` references `./three.core.min.js`)
   - `examples/jsm/controls/OrbitControls.js` (rewrite `from 'three'` → `from './three.module.min.js'`)
   - `LICENSE`
   into `src/nessus_report/web/static/vendor/`, then delete the temporary directory.
2. Update `pyproject.toml` `[tool.setuptools.package-data]` `"nessus_report.web"` to `["templates/*.html", "static/*", "static/vendor/*"]`.
3. Update `src/nessus_report/web/templating.py` `_asset_version()` to iterate `sorted((Path(__file__).parent / "static").rglob("*"))`.

- [ ] **Step 4: Implement `build_overview_telemetry` and `GET /api/overview`**

1. Create `src/nessus_report/services/telemetry.py` with `build_overview_telemetry(session: Session, client_id: int | None = None, status: str | None = None, max_nodes: int = 150) -> dict[str, Any]` querying scalar columns via SQLAlchemy `select(Host.id, Host.request_id, Host.ip, Host.fqdn, Host.server_name, Host.os, Host.validation_ok, Host.sev_counts, Req.ticket_no, Req.status, Req.kind, Client.id, Client.name, Client.brand_color)` (no `data_gz` loaded). Sort `nodes` by risk weight `(c * 10 + h * 4 + m, c, h, m)` descending and slice `[:max_nodes]`.
2. In `src/nessus_report/web/routes/requests.py`, add `@router.get("/api/overview")` (`require_user`) validating optional `client_id` & `status` and returning `JSONResponse(build_overview_telemetry(session, client_id=client_id, status=status))`.

- [ ] **Step 5: Run tests to verify all pass, then commit**

Run: `.venv\Scripts\python.exe -m pytest tests/services/test_telemetry.py tests/web/test_overview.py -v`
Expected: PASS.
Commit:
```bash
git add pyproject.toml src/nessus_report/web/static/vendor/ src/nessus_report/web/templating.py src/nessus_report/services/telemetry.py src/nessus_report/web/routes/requests.py tests/services/test_telemetry.py tests/web/test_overview.py
git commit -m "feat(telemetry): vendor Three.js 0.187.0 locally and add /api/overview endpoint"
```

---

### Task 3: Modern SaaS Light/Dark Hybrid UI Overhaul (`base.html`, `app.css`, `app.js`, `i18n.py`)

**Files:**
- Modify: `src/nessus_report/web/templates/_icons.html`
- Modify: `src/nessus_report/web/templates/base.html`
- Modify: `src/nessus_report/web/static/app.css`
- Modify: `src/nessus_report/web/static/app.js`
- Modify: `src/nessus_report/web/i18n.py`
- Test: `tests/web/test_ui_i18n.py`

**Interfaces:**
- Consumes: `ui_lang`, `tm`, `_`, `icon` macro.
- Produces:
  - Topbar nav link `<a href="/overview">` (`3D Overview` / `Ikhtisar 3D`).
  - Theme toggle button `button[data-theme-toggle]` toggling `document.documentElement.dataset.theme` (`"light"` | `"dark"`) persisted in `localStorage` (`nr_theme`).
  - `[data-theme="dark"]` CSS custom properties and `.telemetry-stage` dark-obsidian container styles in `app.css`.
  - Complete EN/ID translations in `web/i18n.py` (`ID` + `js_strings`).

- [ ] **Step 1: Write the failing tests for navigation link, theme toggle, CSP compliance, and EN/ID translations**

In `tests/web/test_ui_i18n.py`:
1. `test_topbar_has_overview_link_and_theme_toggle_without_inline_scripts`: assert `/overview` link and `data-theme-toggle` button appear in authenticated `/` HTML (`en` shows `"3D Overview"`, `id` shows `"Ikhtisar 3D"`), and no inline `<script>` without `src=`/`type="application/json"` exists.
2. Confirm `test_catalog_has_no_per_wording` continues to pass for all new `ID` entries.

- [ ] **Step 2: Run `tests/web/test_ui_i18n.py` to verify failure**

Run: `.venv\Scripts\python.exe -m pytest tests/web/test_ui_i18n.py -v`
Expected: FAIL (`"3D Overview"` / `data-theme-toggle` missing).

- [ ] **Step 3: Update `_icons.html`, `base.html`, `app.css`, `app.js`, and `web/i18n.py`**

1. Add `sun`, `moon`, `orbit` (or `boxes`/`radar`), and `pause`/`play`/`rotate-ccw` SVG icons in `src/nessus_report/web/templates/_icons.html`.
2. Update `src/nessus_report/web/templates/base.html`:
   - Add `<a href="/overview" ...>` right next to Dashboard (`aria-current="page"` when `path.startswith('/overview')`).
   - Add `<button type="button" class="theme-toggle" data-theme-toggle aria-pressed="false" ...>` beside language switch.
   - Add `{% block head %}{% endblock %}` and `{% block scripts %}{% endblock %}` remain intact.
3. Refresh `src/nessus_report/web/static/app.css`:
   - Modernize `:root` surface tokens (crisp shadows, subtle border-hairlines, refined glassmorphic `.topbar` with `backdrop-filter: blur(12px)`, polished `.card`, `.kpi-card`, `.button`, `.badge`, `.cover-option` active ring).
   - Add `[data-theme="dark"]` variable overrides (deep slate `#0b1120` bg, `#111827` surface, `#1e293b` surface-2, `#f1f5f9` ink, adjusted badge/alert colors with accessible contrast).
   - Add `.telemetry-stage`, `.telemetry-hud`, `.telemetry-drawer`, `.telemetry-tooltip`, `.hero-3d-card` dark-obsidian styles used by `/overview` and `/` widget.
4. Update `src/nessus_report/web/static/app.js`:
   - Initialize theme from `localStorage.getItem("nr_theme")` (default `"light"`) and wire `[data-theme-toggle]` click handler + dispatch `CustomEvent("nr:theme-change")` so 3D scenes can react if needed.
5. Add all new UI strings (nav, theme toggle, `/overview` HUD, drawer, filters, `/` widget, cover color override) to `src/nessus_report/web/i18n.py` (`ID` and `JS_KEYS`), checking zero `\bper\s` wording.

- [ ] **Step 4: Run `tests/web/test_ui_i18n.py` and `tests/web/test_auth.py` to verify pass, then commit**

Run: `.venv\Scripts\python.exe -m pytest tests/web/test_ui_i18n.py tests/web/test_auth.py -v`
Expected: PASS.
Commit:
```bash
git add src/nessus_report/web/templates/_icons.html src/nessus_report/web/templates/base.html src/nessus_report/web/static/app.css src/nessus_report/web/static/app.js src/nessus_report/web/i18n.py tests/web/test_ui_i18n.py
git commit -m "feat(ui): refresh UI/UX with Light/Dark hybrid theme and 3D Overview navigation"
```

---

### Task 4: Dedicated Three.js 3D Security Command Center (`/overview`) & `/` Live 3D Risk Widget

**Files:**
- Modify: `src/nessus_report/web/routes/requests.py`
- Create: `src/nessus_report/web/templates/overview.html`
- Create: `src/nessus_report/web/static/overview.js`
- Modify: `src/nessus_report/web/templates/dashboard.html`
- Create: `src/nessus_report/web/static/dashboard_widget.js`
- Test: `tests/web/test_overview.py`, `tests/web/test_ui_i18n.py`

**Interfaces:**
- Consumes: `build_overview_telemetry`, `/api/overview`, `/static/vendor/three.module.min.js`, `/static/vendor/OrbitControls.js`, `window.uiT`.
- Produces:
  - `GET /overview` (`require_user`) rendering `overview.html`.
  - `GET /` (`dashboard`) passing `overview_seed` JSON (`build_overview_telemetry(session, max_nodes=48)`) to `dashboard.html` + `dashboard_widget.js`.

- [ ] **Step 1: Write the failing tests for `/overview` and `/` 3D widget**

In `tests/web/test_overview.py`:
1. `test_overview_requires_auth`: unauthenticated `GET /overview` redirects to `/login` (or `/setup`).
2. `test_overview_renders_3d_stage_controls_and_strict_csp`: authenticated `GET /overview` returns 200, contains `id="overview-canvas"`, `src="/static/overview.js`, `id="overview-seed"`, filter selects (`client_id`, `status`), inspection drawer (`id="node-drawer"`), fallback table, and response `Content-Security-Policy` still contains `script-src 'self'`.
3. `test_dashboard_includes_3d_risk_widget_and_preserves_requests_table`: authenticated `GET /` renders `id="dashboard-3d-canvas"`, link to `/overview`, `id="overview-seed"`, AND preserves `Assessment Requests`, `New request`, and `#requests-table`.

- [ ] **Step 2: Run tests to verify failure**

Run: `.venv\Scripts\python.exe -m pytest tests/web/test_overview.py -v`
Expected: FAIL (404 on `/overview`, missing `dashboard-3d-canvas` on `/`).

- [ ] **Step 3: Implement `GET /overview`, `overview.html`, and `overview.js`**

1. In `src/nessus_report/web/routes/requests.py`, add `@router.get("/overview")` (`require_user`) passing `overview=build_overview_telemetry(session)`, `labels=STATUS_LABELS`, `kinds=KINDS` to `render(request, "overview.html", ...)`.
2. Create `src/nessus_report/web/templates/overview.html` extending `base.html`:
   - Page header with Client filter `<select>`, Status filter `<select>`, Reset Camera button, Pause/Resume Motion button.
   - Live KPI bar (`Total Requests`, `Total Hosts`, `Critical`, `High`, `Risk Index`).
   - Dark-obsidian `.telemetry-stage` containing `<div id="overview-canvas" class="telemetry-canvas"></div>`, floating HUD legend, hover tooltip `<div id="telemetry-tooltip" hidden>`, WebGL fallback notice `[data-webgl-fallback] hidden`, and click-to-inspect side drawer (`#node-drawer` `hidden`) with Host IP, FQDN, OS, Client, Ticket link (`/requests/{id}`), and Critical/High/Medium counts.
   - Accessible 2D summary table below the stage listing highest-risk hosts.
   - `<script type="application/json" id="overview-seed">{{ overview | tojson }}</script>` + `<script type="module" src="/static/overview.js?v={{ asset_v }}"></script>`.
3. Create `src/nessus_report/web/static/overview.js`:
   - Import `* as THREE` from `./vendor/three.module.min.js` and `{ OrbitControls }` from `./vendor/OrbitControls.js`.
   - Initialize renderer (`antialias: true, alpha: true`), capped pixel ratio `Math.min(window.devicePixelRatio || 1, 2)`, `PerspectiveCamera`, `OrbitControls` (`enableDamping: true`, `dampingFactor: 0.06`, `minDistance: 8`, `maxDistance: 75`), ambient + directional + point lights, subtle polar cyber grid.
   - Build Risk Topology: Client core `IcosahedronGeometry` nodes colored by `brand_color`, connected via `THREE.LineSegments` to orbiting Host `SphereGeometry` nodes colored by severity (`#ef4444` / `#f97316` / `#eab308` / `#38bdf8`).
   - Watch container with `ResizeObserver`, raycast pointer hover/click using NDC coordinates, populate tooltip & drawer strictly via `textContent`, handle `prefers-reduced-motion` + Pause button, dispose geometries/materials cleanly on filter reload (`/api/overview`), and toggle `[data-webgl-fallback]` on WebGL init error.

- [ ] **Step 4: Update `dashboard` route, `dashboard.html`, and `dashboard_widget.js`**

1. In `src/nessus_report/web/routes/requests.py` `dashboard()`, pass `overview_seed=build_overview_telemetry(session, max_nodes=48)`.
2. In `src/nessus_report/web/templates/dashboard.html`, add the sleek `.hero-3d-card` banner with compact Three.js canvas (`#dashboard-3d-canvas`), live Critical/High/Medium/Risk Index summary, and CTA link `<a href="/overview">` (`Open 3D Command Center`), plus `<script type="application/json" id="overview-seed">` and `<script type="module" src="/static/dashboard_widget.js?v={{ asset_v }}"></script>`. Keep all existing KPI cards, status chips, search box, and `#requests-table` intact.
3. Create `src/nessus_report/web/static/dashboard_widget.js` rendering a lightweight, reduced-motion-aware Three.js risk cluster preview inside `#dashboard-3d-canvas` using `#overview-seed`, with `ResizeObserver` and clean WebGL fallback.

- [ ] **Step 5: Run tests to verify pass, then commit**

Run: `.venv\Scripts\python.exe -m pytest tests/web/test_overview.py tests/web/test_ui_i18n.py tests/web/test_requests.py -v`
Expected: PASS.
Commit:
```bash
git add src/nessus_report/web/routes/requests.py src/nessus_report/web/templates/overview.html src/nessus_report/web/static/overview.js src/nessus_report/web/templates/dashboard.html src/nessus_report/web/static/dashboard_widget.js tests/web/test_overview.py
git commit -m "feat(dashboard): add dedicated Three.js 3D Security Command Center and live dashboard widget"
```

---

### Task 5: Full Verification, Docs Update, and Local Merge to `main`

**Files:**
- Modify: `README.md` (document Covers `H` & `I`, per-request cover color, `/overview` 3D Command Center, Light/Dark UI toggle)

- [ ] **Step 1: Update `README.md` and run static checks + full pytest suite**

1. Update `README.md` concisely for Covers `H`/`I`, per-request cover color override, `/overview` Three.js Command Center, and Light/Dark theme toggle.
2. Run:
   - `.venv\Scripts\python.exe -m ruff check src tests`
   - `.venv\Scripts\python.exe -m compileall -q src tests`
   - `.venv\Scripts\python.exe -m pytest -q`
   Expected: exit 0 on all three commands (`0` ruff errors, all tests passing).

- [ ] **Step 2: Live browser & PDF render smoke check**

Start Uvicorn locally in background (or Playwright check against `TestClient`/live port), verify:
1. `/overview` loads with zero console errors, zero CSP violations, and active WebGL `<canvas>` (or graceful fallback under headless flags) + click/filter works.
2. Cover `H` and `I` PDF rendering via `PdfRenderer` produces valid multi-page PDFs with custom color.

- [ ] **Step 3: Commit docs update and merge into local `main`**

```bash
git add README.md
git commit -m "docs: document covers H/I, per-request cover color, and 3D overview dashboard"
git checkout main
git merge --no-ff feat/parser-robustness-logo-branding -m "Merge feat/parser-robustness-logo-branding: covers H/I, custom cover color, Three.js 3D dashboard & modern UI"
.venv\Scripts\python.exe -m pytest -q
```
Expected: clean merge on `main`, full `pytest` passes on `main` (do not push `main` to `origin`).
