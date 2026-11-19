# ADR-002: Nessus connection in the UI, scan picker, host filters, per-client report text

**Status:** Accepted
**Date:** 2026-11-19
**Design canvas:** https://claude.ai/artifact/DKmVqfFcj8NqT6Y28GFTP2

## Context

The app already exports `.nessus` from Nessus, parses it, lets the user tick hosts and renders one PDF per IP with per-client logo, colour and cover (A/B/C). Gaps found in review:

1. Nessus credentials exist only in `.env`; the watcher is scheduled only if they were present at start-up.
2. The scan picker is one `<select>`: no search, folder, status, or choice of an older run (history).
3. The host table has no search or filters, no per-host severity counts, and no way to select by a list of IPs.
4. Report title and footer are hard-coded in `engine/render/views.py`; the document number is the ticket number; the consultant name falls back to `CONSULTANT_DEFAULT`, whose value is outdated.
5. There is no way to see a client's cover before generating.

## Decisions

### D1. Nessus connection stored in the database, encrypted; `.env` wins
- New admin page **Settings › Nessus connection** (`/settings/nessus`): server URL, verify-TLS flag, access key, secret key.
- Keys are encrypted with Fernet (`cryptography` package) using a key derived from `SECRET_KEY` (SHA-256 → urlsafe base64). Stored in the existing `settings` table under the key `nessus_connection` as `{"url", "verify_tls", "access_key_enc", "secret_key_enc"}`.
- If `NESSUS_URL`, `NESSUS_ACCESS_KEY` and `NESSUS_SECRET_KEY` are all set in the environment, they are used and the page shows them read-only. Existing deployments are unchanged.
- If `SECRET_KEY` changes and the stored keys cannot be decrypted, the connection counts as not configured and the page says: "The saved keys can't be read because SECRET_KEY changed. Enter the keys again."
- Keys are never shown again after saving: the page shows the last four characters only.
- **Test connection** lists scans and reports "Connected. N scans visible." or the Nessus error (which never contains credentials).
- **Generate from Nessus login**: username + password → `POST /session` → `PUT /session/keys` (header `X-Cookie: token=<token>`) → `DELETE /session`. The keys are saved immediately. The password is never stored or logged. The page warns: "Generating replaces this Nessus user's current API keys. Anything else using them stops working. Use a dedicated Nessus account for this app."
- The watcher is always scheduled; each tick resolves the connection and does nothing when none is configured.

### D2. Scan picker
- Scans shown as a table (radio per row) with client-side search, folder and status filters (JS in `web/static/request.js`; the CSP forbids inline scripts).
- Choosing a scan loads its runs from `GET /nessus/scans/{scan_id}/history` (JSON) into a "Run" select; default "Latest". The chosen run is stored as `Request.nessus_history_id` and passed to the export as `history_id`.
- A request linked to a specific run is imported regardless of the scan's current status (a past run is already finished).
- After a scan-linked request is created, an import pass runs right away in the background instead of waiting up to 60 s.

### D3. Host table
- Per-host severity counts (critical, high, medium) stored at import as `Host.sev_counts` (JSON `{"4": n, "3": n, "2": n}`); hosts imported before this change show "–".
- Server-side filters on the request page via query string: `q` (substring of IP, FQDN or server name, case-insensitive), `min_sev` (`4` or `3`: at least one finding of that severity or higher), `valid` (`ok` | `failed`).
- A header line shows "N of M hosts selected" (counts all hosts, not only visible ones).
- **Select by IP list**: textarea accepting one entry per line: a single IP, a range `a-b`, or CIDR `a/n`. "Replace selection" selects exactly the matching hosts and unselects the rest; lines that match nothing or can't be parsed are listed back.

### D4. Per-client report text; no hard-coded firm
- New nullable client columns: `report_title` (≤200), `footer_text` (≤300), `doc_number_pattern` (≤200), `default_classification` (≤50).
- Defaults when empty: title "Vulnerability Assessment Report"; footer "{classification} — intended recipient only"; document number = ticket number; classification "Confidential".
- Doc-number placeholders: `{year}` (report date year), `{ticket}`, `{ip}`, `{seq}` (1-based position of the host among the request's hosts by id, zero-padded to 3). Any other `{…}` is rejected when the client is saved.
- Retest reports append " (Retest)" to the title.
- The consultant is persistent: it is the firm that issues every report, whatever the client. `CONSULTANT_DEFAULT` stays as the fallback and becomes exactly `PT. PGAS Telekomunikasi Nusantara (PGNCOM)`. The consultant name in Settings overrides it; the Settings field shows the default as its placeholder. The CLI `--consultant-name` default is the same constant.
- Templates stay fixed in the package (covers A/B/C and the body). Uploading Jinja templates is rejected: it would allow server-side template injection.

### D5. Cover preview
- `GET /clients/{client_id}/cover-preview?cover=A|B|C` renders only the cover, from the client's saved settings and a sample host (IP `10.0.0.10`, server name "SAMPLE-01", FQDN "sample01.example.internal", no findings), with the same CSS and fonts as the PDF.
- That route alone sends `X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'` so the client edit page can show it in an `<iframe>`; picking a cover on the form reloads the iframe with that `cover`.

## Consequences
- New dependency: `cryptography`.
- New DB columns are added on start through `_ADDED_COLUMNS` in `db/session.py`.
- Changing `SECRET_KEY` now also invalidates saved Nessus keys (stated in README and Help).
