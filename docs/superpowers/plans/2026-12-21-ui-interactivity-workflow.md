# UI interactivity and workflow guidance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the revamped web UI feel modern and responsive to the user's actions, and make the report workflow obvious at every step, without leaving the server-rendered, strict-CSP architecture.

**Architecture:** FastAPI + Jinja2 templates in `src/nessus_report/web/templates/`, one stylesheet `static/app.css`, one shared script `static/app.js` (an IIFE split into numbered sections `// N. ...`). Page-specific scripts (`request.js`, `client.js`) stay as they are unless a task names them. No build step, no new dependencies.

**Tech Stack:** Python 3.12, FastAPI, Jinja2, vanilla CSS/JS, pytest (`.venv/Scripts/python -m pytest`), ruff.

**Spec:** No separate spec file. The binding requirements are the user's request ("implement all of it; keep the layout tidy; the app's workflow must be very easy to understand") plus the seven gaps listed in the review: (1) native file input button, (2) native `<details>` triangles, (3) static flash banners, (4) table rows and lane cards not fully clickable, (5) no keyboard shortcuts, (6) no copy button for ticket and IP, (7) thin hover/press/focus feedback. Plus workflow guidance (Task 5).

## Global Constraints

- Strict CSP: `script-src 'self'; style-src 'self'`. No inline `<script>` (other than `type="application/json"` data blocks), no `on*=` attributes, no `style=` attributes anywhere in templates. Tests assert this.
- All new JS goes into `static/app.js` as new numbered sections continuing after `// 6.` (so `// 7.`, `// 8.`, ...), ES5-style like the existing code (`var`, `function`), feature-detected, no globals other than those already present (`window.uiT`).
- Every user-visible string in templates uses `_("English text", **values)`; every new string gets an Indonesian entry in `src/nessus_report/web/i18n.py` (append to the existing late `ID.update({...})` block). Strings used from JS must be added to `JS_KEYS` in `i18n.py` and read with `window.uiT("English text")`.
- Copy style: sentence case, plain verbs, no all-caps labels, no trailing "→" on buttons, no exclamation marks. An action keeps the same name through the flow.
- Use existing design tokens from `app.css` (`--ink`, `--muted`, `--line`, `--line-strong`, `--surface`, `--surface-2`, `--brand-primary`, `--brand-cyan`, `--ok-*`, `--warn-*`, `--bad-*`, `--r-card`, `--ease-ui`, `--shadow-float`, `--font-mono`). Works in light and dark theme (`html[data-theme="dark"]`).
- Motion: only short transitions (<= 220ms) answering a user action; anything automatic must stop under `@media (prefers-reduced-motion: reduce)` (a global rule already zeroes durations; do not fight it).
- Keyboard and screen-reader access: everything clickable is reachable by Tab, has a visible `:focus-visible` ring, and announces state changes (`role="status"` / `aria-live="polite"` for toasts and "Copied").
- Responsive: must look tidy at 1440px, 820px and 390px widths. Breakpoints in use: 1180, 1024, 768, 640, 340px.
- Do not change routes, form field names, CSRF handling, or server behaviour beyond adding template context a task names.
- Each task ends with: full suite `.venv/Scripts/python -m pytest -q` green, `.venv/Scripts/ruff check src tests scripts` clean, one commit on the current branch `feat/ui-revamp` whose message ends with the line `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Do not push.
- New tests go in `tests/web/test_ui_interactions.py` (create it in Task 1; later tasks append). Use the fixtures in `tests/web/conftest.py` and helpers in `tests/web/webhelpers.py` the way `tests/web/test_ui_i18n.py` does.

## Review Focus

- A user on a phone (390px) opens a page with a file picker or a toast: nothing overflows horizontally, the toast does not cover the sticky action bar's buttons permanently.
- A user tabs through a table with clickable rows: links and buttons inside the row keep their own behaviour (clicking "Delete" or an input never navigates the row).
- A user types `n` or `/` inside a text field or textarea: no shortcut fires.
- The app is served over plain http on a LAN (no `navigator.clipboard`): copy still works through the fallback, or fails visibly, never silently.
- JavaScript disabled: flashes still render as readable messages, file inputs still work, rows still have their real `<a>` links.

---

### Task 1: Styled file pickers and disclosure panels

**Files:**
- Modify: `src/nessus_report/web/templates/request_form.html`, `request_detail.html`, `client_form.html`, `inventory.html` (each `.dropzone` block)
- Modify: `src/nessus_report/web/static/app.css`, `src/nessus_report/web/static/app.js` (section 3 only)
- Modify: `src/nessus_report/web/i18n.py`
- Create: `tests/web/test_ui_interactions.py`

**Interfaces:**
- Produces: dropzone markup used by every file input:
  `<label class="dropzone" data-file-drop>` containing the existing `<input type="file" ...>` (now visually hidden with a `.sr-only`-style rule scoped to `.dropzone input[type=file]`, still focusable), an `icon("upload")`, a `<span class="dropzone-cta">` with `_("Choose a file")` (bold, brand colour) followed by ` ` + `_("or drag it here")`, and the existing `.dropzone-name` readout below. Because the wrapper is a `<label>`, clicking anywhere opens the picker without JS.
- Produces: `.disclosure` class for `<details>` panels: `<details class="card disclosure">` with `<summary>` styled as a full-width row, chevron icon (`icon("chevron-down")`, add it to `_icons.html` if missing, Lucide path) rotating 180deg when `[open]`; the native marker removed (`summary::-webkit-details-marker{display:none}`, `summary{list-style:none}`).

- [ ] **Step 1: Write failing tests** in `tests/web/test_ui_interactions.py`:
  `test_dropzones_are_labels_with_cta` — GET `/requests/new` as admin; assert `'<label class="dropzone" data-file-drop>'` in body and `"Choose a file"` in body and no `style=` in body.
  `test_request_detail_disclosures` — create a request with hosts the way existing tests in `tests/web/test_requests.py` do, GET its page, assert `'class="card disclosure"'` appears twice.
- [ ] **Step 2: Run them, expect FAIL.**
- [ ] **Step 3: Implement.** Dropzone: dashed border `--line-strong`, radius `--r-card`, centered column layout, hover and `:focus-within` → border `--brand-primary` and background `--surface-2`; `.drag-over` same plus a 2px ring; when a file is chosen (`.has-file` class toggled by section 3 of app.js in `updateName`), the readout uses font-weight 600 and colour `--ok-fg` (no decorative glyph prefix). Keep all `accept=` attributes and names unchanged. Indonesian: "Choose a file" → "Pilih file", "or drag it here" → "atau seret ke sini".
- [ ] **Step 4: Run tests, expect PASS; run full suite and ruff.**
- [ ] **Step 5: Commit** `feat(ui): styled file pickers and disclosure panels`.

### Task 2: Toast notifications for flash messages

**Files:**
- Modify: `src/nessus_report/web/templates/_messages.html`, `src/nessus_report/web/static/app.css`, `src/nessus_report/web/static/app.js` (new section 7), `src/nessus_report/web/i18n.py`
- Test: `tests/web/test_ui_interactions.py`

**Interfaces:**
- Consumes: `_messages.html` context: `flashes` (list), `error` (str|None), `default_password` (bool), `user`.
- Produces: flashes render inside `<div class="toast-region" aria-live="polite">` as `<div class="toast toast-ok" role="status" data-toast>` (icon `check` + text + `<button type="button" class="toast-close" data-toast-close aria-label="{{ _('Dismiss') }}">{{ icon("x") }}</button>`). The `error` message and the default-password banner stay inline (not toasts) — errors must stay next to the form they describe.

- [ ] **Step 1: Failing test** `test_flash_renders_as_toast` — trigger any action that flashes (e.g. save Nessus settings or create a client as existing tests do), follow the redirect, assert `'class="toast toast-ok"'` and the flash text are in the body; assert the default password banner (see `tests/web/test_default_passwords.py`) still renders with `class="error"`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** CSS: region fixed bottom-right (`right:20px; bottom:20px`, `z-index` above sidebar), max-width 380px; on <=640px full width minus 16px gutters and placed at the top under the mobile bar (`top: 64px; bottom:auto`) so it never covers the sticky action bar. Toast: surface background, 1px line border, `--shadow-float`, left accent 3px `--ok-fg`, enters with 180ms translate+fade. Without JS the toasts stay visible (fixed position) and the close button does nothing; that is acceptable. JS section 7: each `[data-toast]` auto-dismisses after 6000ms (paused while hovered or focused within), close button removes it immediately with a 160ms fade (class `is-leaving`, then remove on `transitionend` or a 200ms timeout). Indonesian: "Dismiss" → "Tutup".
- [ ] **Step 4: PASS + full suite + ruff.**
- [ ] **Step 5: Commit** `feat(ui): show flash messages as dismissible toasts`.

### Task 3: Clickable rows, clickable lane cards, copy buttons

**Files:**
- Modify: `templates/dashboard.html` (requests table rows and `.flow-step` lane items), `templates/clients_list.html` (rows), `templates/request_detail.html` (ticket in the header, IP cells in the hosts table), `static/app.css`, `static/app.js` (new section 8), `i18n.py`
- Test: `tests/web/test_ui_interactions.py`

**Interfaces:**
- Produces: `<tr data-href="/requests/{{ r.id }}">` on dashboard rows and `<tr data-href="/clients/{{ c.id }}/edit">` on client rows (check the real edit URL in `clients_list.html`). The existing `<a>` in the first cell stays (no-JS and keyboard path).
- Produces: copy button macro `copy_button(value, label)` in `_icons.html` or a new `_copy.html` partial: `<button type="button" class="copy-btn" data-copy="{{ value }}" aria-label="{{ _('Copy {label}', label=label) }}" title="...">{{ icon("copy") }}</button>` (add Lucide `copy` icon to `_icons.html`).

- [ ] **Step 1: Failing tests** `test_dashboard_rows_are_clickable` (seed a request, GET `/`, assert `data-href="/requests/` in body) and `test_copy_buttons_on_request_page` (GET a request with hosts, assert `data-copy="<ticket_no>"` and at least one `data-copy="<host ip>"`).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** JS section 8a: delegated click on `tr[data-href]`: ignore if the event target is inside `a, button, input, select, textarea, label, summary, details` or text is being selected (`window.getSelection().toString()`); ctrl/meta/middle click opens in a new tab (`window.open(href, "_blank", "noopener")`); otherwise `window.location.href = href`. CSS: `tr[data-href]{cursor:pointer}`, hover background `--row-hover` plus a 2px inset left bar `--brand-primary`. Lane cards: make the whole `.flow-step.has-work` card hover-lift (border colour change, no shadow jump) and make its primary link/button stretch with the `::after` "stretched link" technique ONLY when the card has exactly one action; otherwise leave as is. JS section 8b: `[data-copy]` click → `navigator.clipboard.writeText` when `window.isSecureContext && navigator.clipboard`, else fallback (temporary readonly textarea positioned off-screen, `select()`, `document.execCommand("copy")`, remove). On success swap the icon for a `check` state (class `is-copied` for 1500ms) and announce `uiT("Copied")` via a single shared visually-hidden `aria-live="polite"` node created once; on failure announce `uiT("Copy failed")`. Indonesian: "Copy {label}" → "Salin {label}", "Copied" → "Disalin", "Copy failed" → "Gagal menyalin", "ticket number" → "nomor ticket", "IP address" → "alamat IP". Add "Copied" and "Copy failed" to `JS_KEYS`.
- [ ] **Step 4: PASS + full suite + ruff.**
- [ ] **Step 5: Commit** `feat(ui): clickable rows and lane cards, copy ticket and IP`.

### Task 4: Keyboard shortcuts and interaction polish

**Files:**
- Modify: `templates/base.html` (shortcut dialog markup + a "Keyboard shortcuts" button in `.sidebar-tools`), `static/app.css`, `static/app.js` (new section 9), `i18n.py`
- Test: `tests/web/test_ui_interactions.py`

**Interfaces:**
- Produces: `<dialog id="shortcuts-dialog" class="shortcuts-dialog" aria-labelledby="shortcuts-title">` listing shortcuts in a `<dl>` with `<kbd>` keys: `/` Search this page, `n` New request (only rendered when `user.can_edit`), `g d` Go to dashboard, `g c` Go to clients, `?` Show keyboard shortcuts, `Esc` Close. A close button inside. Opened by the sidebar button `data-shortcuts-open`.

- [ ] **Step 1: Failing test** `test_shortcuts_dialog_present` — GET `/` as admin, assert `id="shortcuts-dialog"` and `<kbd>/</kbd>` in body; as a viewer (see how `tests/web/test_rbac_audit_readyz.py` signs in a viewer) assert the `New request` shortcut row is absent from the dialog.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** JS section 9: keydown on document; ignore when `e.ctrlKey || e.metaKey || e.altKey`, or the target is `input, textarea, select, [contenteditable]`, or any `dialog[open]` other than the shortcuts dialog is open. `/` → focus the first visible `.search-box input, input[type=search], input[data-filter-input]` (check the real selector used by section 2) and `preventDefault`; `n` → navigate to `/requests/new` if the sidebar's new-request link exists; `g` then `d`/`c` within 1000ms → `/` or `/clients`; `?` → `showModal()` the dialog (fallback: toggle `open` attribute if `showModal` is missing). Polish CSS: buttons `:active { transform: translateY(1px); }`; `.button, button` transition background/border/colour 120ms; a consistent `:focus-visible` ring (`outline: 2px solid var(--brand-primary); outline-offset: 2px`) on `a, button, summary, input, select, textarea, [tabindex]`; `kbd` styling (mono, 1px line border, 0 1px 0 bottom shadow using `--line-strong`, radius 6px, padding 1px 6px). Dialog: centered, max-width 440px, radius `--r-card`, `::backdrop` rgba(14,27,44,.45). Indonesian: "Keyboard shortcuts" → "Pintasan keyboard", "Search this page" → "Cari di halaman ini", "Go to dashboard" → "Buka dasbor", "Go to clients" → "Buka klien", "Show keyboard shortcuts" → "Tampilkan pintasan keyboard", "then" → "lalu".
- [ ] **Step 4: PASS + full suite + ruff.**
- [ ] **Step 5: Commit** `feat(ui): keyboard shortcuts and clearer hover, press and focus states`.

### Task 5: Workflow guidance — next step on each request, first-run checklist

**Files:**
- Modify: `templates/request_detail.html`, `templates/dashboard.html`, `src/nessus_report/web/routes/` (only the dashboard route, to add first-run context), `static/app.css`, `i18n.py`
- Test: `tests/web/test_ui_interactions.py`

**Interfaces:**
- Produces: on the request page, directly under the progress rail, one `<div class="next-step next-step-{{ kind }}" role="note">` card with an icon, a bold one-line title and one sentence, plus at most one primary action that already exists on the page (link or `href="#hosts"` anchor; add `id="hosts"` to the hosts card if missing). Copy per `req.status` (status values: draft, waiting_scan, importing, imported, generating, generated, archived, failed):
  - draft / waiting_scan: "Next: attach the scan" — "Upload the .nessus export or wait for the linked Nessus scan to finish. The page updates by itself."
  - importing: "Importing the scan" — "Hosts appear here when the import finishes. The page updates by itself."
  - imported with unnamed hosts: "Next: name the hosts" — "{n} host(s) still have no server name. Fill them in below, then generate the reports." action "Review hosts" → `#hosts`
  - imported, all named: "Next: generate the reports" — "Check the hosts you want, then press Generate selected." action "Go to hosts" → `#hosts`
  - generating: "Generating reports" — "You can leave this page; generation continues in the background."
  - generated: "Next: deliver the reports" — "Download the ZIP for the client. Edit details and regenerate if anything changes." (reuse the existing download action URL if present on the page, else no action)
  - failed: "Generation failed" — "Open the failed hosts below, fix the cause, then press Retry failed." (kind `bad`)
  - archived: no card.
- Produces: dashboard empty state becomes a first-run checklist `<ol class="setup-checklist">` with three items, each showing done/todo state: 1 "Add a client" (done when at least one client exists; action `/clients/new` — verify the real URL), 2 "Connect Nessus or prepare a .nessus export" (done when Nessus is configured; action `/settings/nessus`, admins only; for others show the text without a link), 3 "Create your first request" (action `/requests/new`, only when the user can edit). The dashboard route passes `client_count` and `nessus_configured` (find how `settings_nessus` determines "Connected"/"Not connected" and reuse that helper; do not duplicate logic).

- [ ] **Step 1: Failing tests** `test_next_step_for_imported_request` (request with an unnamed host → body contains "Next: name the hosts"), `test_next_step_for_generated_request` if a generated fixture exists (otherwise set `status="generated"` on the model in the test), `test_first_run_checklist` (fresh app with no requests: GET `/` contains `class="setup-checklist"` and "Add a client").
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Styling: next-step card is a single row (icon 20px, text, action on the right; stacks on <=640px), background `--surface`, 1px line border, 3px left accent: info → `--brand-primary`, live (importing/generating) → `--brand-cyan`, ok (generated) → `--ok-fg`, bad → `--bad-fg`. Checklist: numbered circles reusing `.flow-num` look; done items get the `check` icon in an `--ok-fg` circle and muted strike-free text "Done". Add Indonesian for every new string (use "{n} host" style for the plural like existing entries).
- [ ] **Step 4: PASS + full suite + ruff.**
- [ ] **Step 5: Commit** `feat(ui): next-step guidance on requests and a first-run checklist`.
