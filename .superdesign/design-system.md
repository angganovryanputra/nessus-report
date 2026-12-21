# Nessus Report — Design System (revamp 2026-12)

## Product context
- What it is: an internal, self-hosted "report desk" for a security consulting team. It turns Nessus vulnerability scans into client-ready PDF reports (per-host reports, an executive summary, Excel/CSV exports, a ZIP bundle).
- Who uses it: VA/PT analysts and operators (role Operator), team leads (Admin), occasional read-only reviewers (Viewer). Bilingual UI: English and Bahasa Indonesia, so labels must tolerate ~30% longer strings.
- Job to be done: "Get from a finished scan to a correct, branded report set for the client, quickly and without mistakes."
- Deployment: Docker on a mini PC / LAN / Tailscale. Must be light: strict CSP (no inline script/style, no CDNs), works offline, no images required for layout.

## Core workflow (a real sequence — numbering allowed here only)
1. Client — add the client once (logo, report language EN/ID, cover style A–G, brand colour).
2. Scan — create an assessment request: pick a Nessus scan from the server or upload a .nessus file. Retests link to a parent request.
3. Review hosts — on the request page, check imported hosts, fix server names, resolve validation failures (red), filter by severity.
4. Reports — generate per-host PDFs, the executive summary, Excel/CSV; download all as ZIP. Progress is live.

## Information architecture
Left sidebar (248px, collapses to an off-canvas drawer below 900px):
- Top: logo image (`logo.png`, 28px) + "Nessus Report".
- Primary action button: "New request".
- Group "Work": Dashboard, Clients, 3D Overview.
- Group "System": Storage, Settings (admin only), Help.
- Bottom: user block (username, role pill, Change password, Log out), theme toggle (light/dark), language switch EN/ID, version + short commit in small text.

Pages: Login, First-run setup, Dashboard (requests list + queue status), New/Edit request, Request detail, Clients list, Client form, Host inventory, 3D Overview, Storage, Settings (branding, users, backup), Nessus settings, Audit log, Updates, Help, Change password.

## Colour
| Token | Hex | Use |
| --- | --- | --- |
| Ink Navy | #0E1B2C | Sidebar background, headings, login field background |
| Signal Blue | #0A7BC0 | Primary buttons, links, active nav indicator, focus ring base |
| Scan Cyan | #22B8F0 | ONLY for live state: progress bars, the login scan sweep, "running" status |
| Paper | #F5F7FA | App background (cool grey, never cream) |
| Surface | #FFFFFF | Panels, tables, forms |
| Steel | #5A6B7D | Secondary text, icons, table headers |
| Line | #E1E6EC | Borders and dividers |
| Ink | #14202E | Body text |

Severity (functional, never decorative): Critical #B42318 on #FEF3F2, High #C4320A on #FFF4ED, Medium #A15C07 on #FEF9E7, Low #0B6AA2 on #EEF7FD, Info #475467 on #F2F4F7.
Status: success #067647 on #ECFDF3, warning #B54708 on #FFFAEB, error #B42318 on #FEF3F2.
Dark theme: background #0B1422, surface #111C2C, line #1F2C3D, ink #E6EDF5, steel #93A3B5; Signal Blue lightens to #3AA3E3.

No gradients as decoration. No purple, pink or neon. No acid green.

## Typography
- IBM Plex Sans (self-hosted woff2, weights 400, 500, 600) for all UI.
- IBM Plex Mono (400) ONLY for data that is literally code-like: IP addresses, CIDRs, ticket/document numbers, commit hashes, API key fragments. Never for labels.
- Scale (px): 12.5 caption, 14 body/table, 16 lead, 20 section title, 26 page title, 34 login headline. Line-height 1.5 body, 1.2 headings. Headings 600 with -0.01em tracking.
- Sentence case everywhere. No ALL-CAPS eyebrow labels, no letter-spaced kickers, no "WORD — fragment" labels, no middle-dot meta strings, no arrows appended to button text.

## Shape, depth, spacing
- Radius by hierarchy: page panels 14px, nested blocks 10px, inputs/buttons 8px, pills 999px. Tables are flush inside panels (no per-row cards).
- Depth: panels use a 1px Line border and no shadow; only floating layers (menus, drawer, toasts) get a shadow `0 12px 32px rgba(14,27,44,.16)`.
- Spacing scale 4/8/12/16/24/32/48. Page gutter 32px desktop, 16px mobile. Content max width 1280px.
- Avoid the generic card grid: prefer one panel per topic with clear section headings, dense readable tables, and an inline KPI strip (numbers in a single row separated by dividers) instead of four identical stat cards.

## Signature elements (spend boldness here only)
1. Login "scan field": the left side of the login page is Ink Navy with a quiet grid of small host dots (pure CSS). One slow vertical Scan Cyan sweep line crosses the grid; as it passes, a few dots light up in severity colours and fade. Single orchestrated motion, disabled with prefers-reduced-motion. No photos, no illustrations, no external assets.
2. Workflow rail: on Request pages, a horizontal 4-step rail (Scan imported → Hosts reviewed → Reports generated → Delivered) shows where the request is, with counts (e.g. "12 hosts, 2 need names") and the next action as the primary button. The rail reuses the scan-line motif: the completed segment is Signal Blue, the active segment animates a thin Scan Cyan progress line while reports render.

## Components
- Buttons: primary (Signal Blue fill, white text), secondary (white, Line border, Ink text), ghost (text only), danger (error red text, red fill only in confirm dialogs). Height 36px, 14px/500.
- Inputs: 38px, 1px Line border, 8px radius, Signal Blue focus ring 3px at 20% alpha. Labels above, helper text below in Steel.
- Status pills: small, tinted background + darker text, with a 6px dot. Statuses: Draft, Importing, Ready, Rendering (cyan dot pulses), Generated, Archived, Failed.
- Severity counts in tables: compact coloured numerals (Crit / High / Med / Low) not big badges.
- Tables: 44px rows, sticky header in Steel 12.5px/500, row hover Paper, selected row light Signal Blue tint, checkbox column for bulk actions, bulk action bar slides up from bottom when rows are selected.
- Empty states: one line saying what to do plus the primary action ("No requests yet. Create one from a Nessus scan or a .nessus file." + "New request").
- Alerts: inline banner with icon; the default-password warning is a persistent error banner at the top of main content with a "Change password" link.
- Icons: Lucide line icons, 18px, 1.75 stroke.

## Motion
- Durations 120–200ms, easing cubic-bezier(.2,0,0,1). Motion only responds to actions (open drawer, expand row, confirm) plus the two signature live states. No fade-up-on-scroll, no hover lift on cards.

## Constraints for generated designs
- Use ONLY the fonts, colours, spacing and component styles defined here. Do not introduce other fonts, colours or visual styles.
- Always render the real logo image in the sidebar and on the login page; never replace it with initials, an emoji, an invented mark or text alone.
- Content is realistic: clients like "PT Bank Nusantara", tickets like "VA-2026-0142", IPs like 10.20.4.17, hosts like "srv-core-db01".
