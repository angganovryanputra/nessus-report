# Design Spec: International Covers (H & I), Custom Cover Colors, Three.js 3D Dashboard & UI/UX Refresh

**Date:** 2026-12-19
**Branch:** `feat/parser-robustness-logo-branding` → merge to `main`

## 1. Goals

1. Expand the PDF report cover library with two international-standard consulting cover templates (`H` and `I`) featuring proper issuer-vs-recipient logo hierarchy and full custom brand color support.
2. Allow per-request custom cover color overrides (`Request.cover_color`) alongside live color preview in the client cover previewer and CLI `--brand-color`.
3. Refresh the web UI/UX with a Modern SaaS Light/Dark Hybrid theme (light default + persisted dark mode toggle in the topbar, glassmorphic navigation, refined cards/tables/controls) while preserving strict CSP (`script-src 'self'`) and EN/ID i18n.
4. Add a dedicated Three.js 3D Security Command Center at `/overview` (backed by `/api/overview`) visualizing an interactive 3D Risk Topology across clients, requests, and host severities, plus a compact live 3D risk widget on `/` (`dashboard.html`).
5. Verify everything end-to-end (unit/integration tests, Ruff lint, live browser/PDF check) and merge all changes into local `main`.

## 2. Cover Templates & Custom Color

### 2.1 New Covers (`H` and `I`)
- **`H` — Executive Asymmetric (`Asimetris Eksekutif`)**: Clean light A4 cover with a structured top issuer bar (Consultant logo top-left, Classification badge top-right), asymmetric brand accent column/rule, bold condensed title, dedicated **"Prepared For" recipient card** displaying the Client logo (`.cv-tile` optional frame) and client name, target host/scope summary, findings posture strip, and formal document metadata footer.
- **`I` — Cyber Dark Frame (`Bingkai Gelap Siber`, `uses_image=True`)**: Deep brand-shaded dark A4 canvas (`var(--deep)`) with optional full-bleed tinted cover image or geometric cyber grid pattern, framed inner border, top issuer strip (Consultant logo inside light/crisp badge top-left + Classification pill top-right), prominent **"Prepared For"** Client logo tile + client name above the title/target block, elevated translucent findings summary card, and dark-surface document metadata footer.
- All colors derive from `--brand`, `--deep`, `--on`, `--bink`, `--btint`, `--bwash` via `covers/_parts.html.j2` `vars(v)`.

### 2.2 Per-Request Custom Cover Color & Live Preview
- `Request.cover_color: String(20) | None` (nullable `#RRGGBB`, added via `_ADDED_COLUMNS` migration in `db/session.py`).
- `build_context_for_host` and `build_rollup_context` resolve `brand_color = request.cover_color or client.brand_color or DEFAULT_BRAND`.
- `request_form.html` + `request.js` provide a color picker + hex input + reset-to-client-default button for `cover_color`.
- `/clients/{client_id}/cover-preview` accepts optional `color` query param (`#RRGGBB`); `client.js` forwards `color=` so live preview updates immediately as the user picks a color.
- `cli.py` `generate` accepts `--brand-color` (default `DEFAULT_BRAND`, validated `#RRGGBB`).

## 3. Three.js Delivery & Strict CSP

- **Strict CSP preserved:** `script-src 'self'` stays untouched in `src/nessus_report/web/app.py`. No inline scripts, no importmaps, no external CDN requests.
- **Local vendoring:** Vendor `three@0.187.0` (`three.module.min.js`, `three.core.min.js` if referenced, `OrbitControls.js` with `from 'three'` rewritten to `from './three.module.min.js'`, and `LICENSE`) into `src/nessus_report/web/static/vendor/`.
- **Packaging & cache-busting:** Update `pyproject.toml` `[tool.setuptools.package-data]` (`"static/*"`, `"static/vendor/*"`) and `web/templating.py` `_asset_version()` (`rglob("*")`).

## 4. Telemetry API (`/api/overview`) & Dedicated 3D Dashboard (`/overview`)

### 4.1 `/api/overview`
- Route: `GET /api/overview` (protected by `require_user`), optional query params `client_id: int | None`, `status: str | None`.
- Service: `src/nessus_report/services/telemetry.py` (`build_overview_telemetry`) queries `Client`, `Request`, and `Host` metadata columns (`Host.sev_counts`, `ip`, `fqdn`, `server_name`, `os`, `validation_ok`) **without** undeferring `Host.data_gz`.
- Response JSON:
  - `kpis`: `total_requests`, `active_queue`, `completed_requests`, `total_hosts`, `critical`, `high`, `medium`, `risk_index` (0–100 normalized aggregate score).
  - `clients`: list of `{ id, name, brand_color, request_count, host_count, critical, high, medium }`.
  - `nodes`: capped at top 150 highest-risk hosts (`(critical*10 + high*4 + medium)` descending) with `{ host_id, request_id, ticket_no, client_id, client_name, brand_color, status, kind, ip, label, os, critical, high, medium, validation_ok }`.
  - `filters`: `{ clients: [{id, name}], statuses: [...] }`.

### 4.2 `/overview` Page & `overview.js`
- Route: `GET /overview` (`require_user`) renders `overview.html` with server-rendered KPI strip, client/status filter controls, camera controls (Reset View, Pause/Resume Orbit), Three.js dark-obsidian viewport container, click-to-inspect side drawer, and accessible 2D fallback summary table.
- `overview.js` (`<script type="module" src="/static/overview.js?v=...">`):
  - Uses `THREE.WebGLRenderer({ antialias: true, alpha: true })` with `setPixelRatio(Math.min(window.devicePixelRatio, 2))` and `ResizeObserver` (`renderer.setSize(w, h, false)`).
  - Uses `OrbitControls` with `enableDamping = true`, `dampingFactor = 0.06`, `minDistance = 8`, `maxDistance = 75`, and `autoRotate` (disabled automatically when `prefers-reduced-motion: reduce` matches or user clicks Pause).
  - Builds a 3D Risk Topology: Client core nodes (`IcosahedronGeometry`) arranged in an orbital ring tinted by `client.brand_color`, surrounded by orbiting Host nodes (`SphereGeometry` scaled and color-coded by highest severity: Critical `#ef4444`, High `#f97316`, Medium `#eab308`, Clean `#38bdf8`), connected by subtle line segments and faint orbital grid rings.
  - `THREE.Raycaster` handles hover tooltips (positioned cleanly using `textContent`) and click selection opening the inspection drawer with a link to `/requests/{request_id}`.
  - Filter changes fetch `/api/overview`, dispose old GPU geometries/materials before clearing the scene group, and rebuild smoothly.
  - If WebGL context creation fails, shows the built-in 2D summary fallback gracefully.

### 4.3 `/` Dashboard Refresh & Compact 3D Widget
- `/` (`dashboard.html`) preserves all existing KPI counts, filter chips, search, sortable `Assessment Requests` table, and EN/ID strings.
- Adds a compact dark-obsidian Three.js Risk Telemetry hero card above/beside the KPI grid (`dashboard_widget.js`), seeded from a `<script type="application/json" id="overview-seed">` block (CSP-safe) showing a live rotating 3D risk cluster + severity breakdown + direct **"Open 3D Command Center"** (`/overview`) CTA.

## 5. UI/UX Light/Dark Hybrid Refresh & i18n

- `base.html`: Adds `"3D Overview"` (`/overview`) nav link and `[data-theme-toggle]` button in `.topbar`.
- `app.css`: Defines refined modern SaaS light tokens (`:root`) and `[data-theme="dark"]` palette, subtle glassmorphic topbar, crisp borders, elevated cards, animated micro-transitions (gated by `prefers-reduced-motion`), and dark-obsidian `.telemetry-stage` styles for both themes.
- `app.js`: Persists `nr_theme` (`"light"` | `"dark"`) in `localStorage` and updates `document.documentElement.dataset.theme` + `aria-pressed`.
- `web/i18n.py`: Adds EN/ID translations for all new UI strings (zero `"per <noun>"` phrasing in `ID`, preserving `test_catalog_has_no_per_wording`).
