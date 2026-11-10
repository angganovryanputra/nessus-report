# Nessus Report Generator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Dockerised web app that turns Nessus `.nessus` files into branded, per-IP English PDF reports (new assessment and retest), with client/inventory/request CRUD and local file cleanup, running on a Mini PC.

**Architecture:** One Python package with a framework-free `engine` (parse → group → analyse → validate → render HTML → Chromium PDF) used by both a CLI and a FastAPI web app. The web app stores parsed data in SQLite, queues one report job per host in a table, and runs N Playwright Chromium workers inside the same process. Single container, one volume `/data`.

**Tech Stack:** Python 3.12, FastAPI, Jinja2, SQLAlchemy 2 + SQLite (WAL), Playwright (Chromium), defusedxml, httpx, argon2-cffi, itsdangerous, typer, pypdf (tests), pytest + pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-11-10-nessus-report-generator-design.md`
**Visual reference (approved mockups, contain client data — never copy into the repo):** `/path/to/client/.superpowers\brainstorm\512-1794284967\content\` — `cover-options.html` (covers A/B/C; B and C must be re-done with light backgrounds), `charts-v4.html` (summary pages, English copy), `workflow-detail.html` (findings overview + detail blocks).
**Golden fixture (client data — never commit):** path from env `NESSUS_GOLDEN_FIXTURE`, currently `/path/to/client/fixtures\scan.nessus`. Golden tests are skipped when the env var is unset.

## Global Constraints

- Report text is English, formal and factual. Section headings exactly: "Exploitability Indicators", "Vulnerability Age", "CVSS v3 Score Distribution", "Top Remediation Priorities", "Remediation by Package", "Detected Services", "Exploit Code Maturity", "Findings Overview", "Finding Details", "Appendix A", "Appendix B", "Comparison with Initial Assessment".
- Retest report title: "Vulnerability Assessment Report (Retest)"; normal: "Vulnerability Assessment Report".
- Consultant name default: "PT. PGAS Telekomunikasi Nusantara". Footer text: "Confidential — intended recipient only" (classification configurable per request, default "Confidential").
- Palette: crit `#C0262D`, high `#EA6A1F`, med `#F2B705`, low `#4A86D9`, info `#A3ADB5`, accent `#0B6E79`, ink `#1E2328`, mute `#5E6970`, rule `#E2E7E6`. All backgrounds light. Fonts Archivo + IBM Plex Mono bundled as local files (no network at render time).
- Numbers formatted with thousands separator "," and decimal "." (e.g. `1,123`). EPSS shown with one decimal (`94.9%`); share-of-findings percentages in narratives rounded to whole numbers (`37%`, `72%`).
- XML parsing only via `defusedxml`; never `xml.etree` on untrusted input.
- A finding = `ReportItem` with severity ≥ 1. Severity 0 items are "services/info" only.
- CVE counts are unique sets, never sums.
- Missing VPR/EPSS/CVSS render as "—" and are excluded from statistics; never coerced to 0.
- Detail blocks only for Critical and High groups; Medium/Low in Appendix A.
- PDF file names: `{IP}_{ServerName}.pdf`, retest `{IP}_{ServerName}_Retest.pdf`; server name sanitised: every char outside `[A-Za-z0-9_-]` → `-`, runs of `-` collapsed, leading/trailing `-` stripped; empty result → IP only.
- Secrets only from `.env`; `.env`, `/data`, `*.nessus` are git-ignored.
- Default `WORKERS=4`; container `mem_limit: 12g`; image `linux/amd64`.
- Upload limit default 2 GB (`MAX_UPLOAD_MB=2048`); logos PNG/JPG only (SVG rejected to avoid script injection).

## Review Focus

1. A `ReportHost` missing `host-ip`, `host-fqdn`, `operating-system` or `HOST_START` → parses; IP falls back to `ReportHost@name`; fields render "—". (Test in Task 2.)
2. Plugin names in non-Oracle formats (USN, DSA, RHSA, KB, plain names) → always grouped, never dropped; unknown formats become their own group. (Test in Task 3.)
3. Server names with `/ \ : * ? " < > |` or spaces → valid file names, no path traversal. (Test in Task 7.)
4. `plugin_output` of several MB (e.g. package lists) → truncated to 60 lines in the PDF with "(output truncated — N more lines)". (Test in Task 6.)
5. Retest after the parent request's files were deleted → comparison still works from DB data. (Test in Task 12.)

---

## File Structure

```
pyproject.toml  Dockerfile  docker-compose.yml  .env.example  .gitignore  README.md
src/nessus_report/
  config.py                     Settings (pydantic-settings, env)
  engine/
    models.py                   Finding, HostData (+ to_dict/from_dict)
    parser.py                   iter_hosts()
    grouping.py                 package_key(), FindingGroup, group_findings()
    versions.py                 parse_should_be(), rpm_name()
    remediation.py              os_family(), remediation_command()
    analytics.py                HostSummary, build_summary()
    narratives.py               English sentence builders
    validate.py                 ValidationResult, reconcile()
    retest.py                   GroupStatus, NewFinding, RetestResult, compare()
    render/context.py           ReportContext, build_filename()
    render/html.py              render_report_html()
    render/pdf.py               PdfRenderer
    render/templates/           report.html.j2, covers/{a,b,c}.html.j2, partials/*.j2, report.css
    render/fonts/               Archivo*.ttf, IBMPlexMono*.ttf, OFL.txt
  cli.py                        `nessus-report generate`
  db/models.py  db/session.py   SQLAlchemy models, engine/session, create_all
  services/ingest.py            ingest_file()
  services/inventory.py         upsert_names(), resolve_server_name(), csv import/export
  services/generate.py          enqueue_request(), build_context_for_host(), zip_request()
  services/storage.py           disk_usage(), delete_request_files(), janitor()
  worker/queue.py               claim_next(), complete(), fail()
  worker/runner.py              WorkerPool
  integrations/nessus.py        NessusClient
  integrations/watcher.py       watch_once()
  web/app.py  web/auth.py  web/routes/*.py  web/templates/*.html  web/static/app.css
tests/ (mirrors src; tests/conftest.py holds nessus_xml() builder)
```

---

### Task 1: Project skeleton, test fixture builder

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `src/nessus_report/__init__.py`, `src/nessus_report/config.py`, `tests/conftest.py`, `tests/test_conftest.py`

**Interfaces:**
- Produces: `tests/conftest.py::nessus_xml(hosts: list[dict]) -> str` and fixture `write_nessus(tmp_path) -> Callable[[list[dict]], Path]`. Host dict: `{"name": str, "props": dict[str,str], "items": list[dict]}`; item dict keys: `plugin_id, plugin_name, family, severity, port=0, protocol="tcp", svc_name="general"` plus any child tag name → text (e.g. `"vpr_score": "9.7"`, `"cve": ["CVE-1","CVE-2"]` → repeated `<cve>`).
- Produces: `config.Settings` with fields `data_dir: Path = /data`, `workers: int = 4`, `max_upload_mb: int = 2048`, `secret_key: str`, `nessus_url: str|None`, `nessus_access_key: str|None`, `nessus_secret_key: str|None`, `nessus_verify_tls: bool = False`, `auto_delete_nessus: bool = True`, `retention_days: int = 0`, `tmp_ttl_days: int = 7`; `get_settings()` cached.

- [ ] **Step 1:** `git init` in `D:\0x13 PROJECT\Nessus-Report`; `.gitignore` covers `.env`, `data/`, `*.nessus`, `__pycache__/`, `.venv/`, `.superpowers/`, `*.pdf`.
- [ ] **Step 2:** Write `tests/test_conftest.py::test_builder_roundtrip`: build one host with one item having `cve: ["CVE-2021-4034"]`, parse result with `defusedxml.ElementTree.fromstring`, assert `ReportHost@name`, `ReportItem@severity == "3"`, one `<cve>` child.
- [ ] **Step 3:** Run `pytest tests/test_conftest.py -v` → FAIL (no builder).
- [ ] **Step 4:** Implement builder producing `<NessusClientData_v2><Report name="test">…</Report></NessusClientData_v2>`; pyproject with deps above, `[project.scripts] nessus-report = "nessus_report.cli:app"`, pytest `asyncio_mode = "auto"`.
- [ ] **Step 5:** `pip install -e .[dev]` then `pytest -v` → PASS.
- [ ] **Step 6:** Commit `chore: project skeleton and nessus test builder`.

### Task 2: Engine models and streaming parser

**Files:**
- Create: `src/nessus_report/engine/models.py`, `src/nessus_report/engine/parser.py`
- Test: `tests/engine/test_parser.py`

**Interfaces:**
- Produces `Finding` (frozen dataclass): `plugin_id:int, plugin_name:str, family:str, severity:int, port:int, protocol:str, svc_name:str, synopsis:str, description:str, solution:str, plugin_output:str, see_also:list[str], cves:list[str], cvss3_base:float|None, cvss3_vector:str|None, vpr:float|None, epss:float|None, exploit_available:bool, exploit_maturity:str|None, kev_date:date|None, malware:bool, metasploit:bool, age_of_vuln:str|None, vuln_pub_date:date|None, patch_pub_date:date|None, plugin_pub_date:date|None`; property `match_key -> tuple[int,int,str]` = `(plugin_id, port, protocol)`.
- Produces `HostData`: `name:str, ip:str, fqdn:str|None, os:str|None, credentialed:bool, scan_start:datetime|None, scan_end:datetime|None, findings:list[Finding], services:list[Finding], raw_counts:dict[int,int]`; `to_dict()`, `HostData.from_dict(d)` round-trip exactly (dates as ISO strings).
- Produces `parser.iter_hosts(path: Path) -> Iterator[HostData]` and `parser.report_name(path) -> str|None`.

- [ ] **Step 1: failing tests**
  - `test_parses_fields`: item with `vpr_score 9.7, epss_score 0.9492, cvss3_base_score 7.8, cisa-known-exploited 2022/07/18, exploit_available true, exploit_framework_metasploit true, exploited_by_malware true, patch_publication_date 2022/01/25, see_also "a\nb"` → corresponding typed values; `see_also == ["a","b"]`; `kev_date == date(2022,7,18)`.
  - `test_missing_optional_is_none`: no vpr/epss/cvss → `None` (not 0).
  - `test_severity_split`: 2 items sev 0, 3 items sev ≥1 → `len(services)==2`, `len(findings)==3`, `raw_counts == {0:2, 1:..}` counted directly from XML attributes.
  - `test_missing_host_props` (Review Focus 1): no `HostProperties` children → `ip == name`, `fqdn is None`, `scan_start is None`.
  - `test_rejects_entity_expansion`: billion-laughs DOCTYPE → raises `defusedxml.EntitiesForbidden`.
  - `test_roundtrip_dict`: `HostData.from_dict(h.to_dict()) == h`.
  - `test_golden_host` (skip if no `NESSUS_GOLDEN_FIXTURE`): host `10.0.10.30` → `raw_counts == {0:71,1:11,2:215,3:567,4:133}`, `len(findings)==926`, unique CVEs `3973`, `fqdn == "host01.example.internal"`, `credentialed is True`, `scan_start.date() == date(2026,11,9)`; total hosts in file `177`.
- [ ] **Step 2:** `pytest tests/engine/test_parser.py -v` → FAIL.
- [ ] **Step 3:** Implement with `defusedxml.ElementTree.iterparse(path, events=("end",))`, handling only `ReportHost` elements and calling `elem.clear()` after each. `HOST_START` format `"%a %b %d %H:%M:%S %Y"` (collapse double spaces first). Dates `%Y/%m/%d`. Bool fields true only for text `"true"`.
- [ ] **Step 4:** `pytest tests/engine/test_parser.py -v` → PASS (golden runs in < 120 s).
- [ ] **Step 5:** Commit `feat(engine): streaming .nessus parser`.

### Task 3: Grouping by package, versions, remediation commands

**Files:**
- Create: `engine/grouping.py`, `engine/versions.py`, `engine/remediation.py`
- Test: `tests/engine/test_grouping.py`, `tests/engine/test_versions.py`, `tests/engine/test_remediation.py`

**Interfaces:**
- `package_key(plugin_name: str) -> str|None`: regex `^.*?:\s*(?P<pkg>.+?)\s*\((?:ELSA|RHSA|CESA|ALSA|RLSA|USN|DSA|DLA|ALAS|SUSE-SU|openSUSE-SU|FEDORA|MGASA)[-\w:.]*\)` → `pkg`; else `None`.
- `FindingGroup` dataclass: `key:str` (`"pkg:<name>"` or `"plugin:<id>"`), `title:str`, `is_package:bool`, `findings:list[Finding]`; properties `max_severity:int`, `max_vpr:float|None`, `unique_cves:set[str]`, `kev_count`, `metasploit_count`, `malware_count`, `exploit_count`, `latest:Finding` (max `patch_pub_date`, ties → max `plugin_id`), `severity_counts:dict[int,int]`.
- `group_findings(findings: list[Finding]) -> list[FindingGroup]` sorted by `(-(max_vpr or -1), -max_severity, -len(findings), title)`.
- `versions.parse_should_be(plugin_output: str) -> list[tuple[str,str]]` from consecutive lines `Remote package installed : X` / `Should be : Y` (whitespace-tolerant); `versions.rpm_name(nevra: str) -> str` (`"polkit-libs-0.115-11.0.1.el8"` → `"polkit-libs"`: drop the last two `-`-separated segments).
- `remediation.os_family(os: str|None) -> Literal["rhel","debian","windows","other"]` (Oracle/Red Hat/CentOS/Rocky/Alma/Fedora → rhel; Ubuntu/Debian → debian; Windows → windows).
- `remediation.remediation_command(family, packages: list[str], kernel: bool) -> str|None`: rhel → `sudo dnf update <pkgs>` (+ ` && sudo reboot` if kernel); debian → `sudo apt-get install --only-upgrade <pkgs>` (+ reboot if kernel); others → `None`. `kernel` is true when any package name starts with `kernel`.

- [ ] **Step 1: failing tests**
  - `package_key("Oracle Linux 8 : polkit (ELSA-2022-0267)") == "polkit"`; `"Oracle Linux 7 / 8 : Unbreakable Enterprise kernel (ELSA-2026-500573)"` → `"Unbreakable Enterprise kernel"`; `"Ubuntu 20.04 LTS : OpenSSL vulnerabilities (USN-6188-1)"` → `"OpenSSL vulnerabilities"`; `"SSL Certificate Cannot Be Trusted"` → `None`; `"KB5034441: Windows 10 Security Update"` → `None`.
  - `test_every_finding_in_exactly_one_group` (Review Focus 2): mixed list of 6 findings incl. unknown formats → sum of group sizes == 6 and set of ids identical.
  - `test_sort_order`: VPR None group sorts after VPR 5.0 group.
  - `test_latest_advisory`: group with patch dates 2024/06/20 and 2026/11/02 → `latest` is the 2026 one.
  - versions: polkit output from spec §7 → `[("polkit-0.115-11.0.1.el8","polkit-0.115-13.0.1.el8_5.1"),("polkit-libs-0.115-11.0.1.el8","polkit-libs-0.115-13.0.1.el8_5.1")]`; `rpm_name("kernel-uek-5.4.17-2102.201.3.el8uek") == "kernel-uek"`.
  - remediation: `remediation_command("rhel", ["polkit","polkit-libs"], False) == "sudo dnf update polkit polkit-libs"`; kernel-uek → `"sudo dnf update kernel-uek && sudo reboot"`; windows → `None`.
  - Golden: host 10.0.10.30 → 225 groups; first group key `pkg:polkit` (VPR 9.7); kernel group has 104 findings, 1,123 unique CVEs, kev_count 19, metasploit_count 11; group max-severity distribution `{4:61, 3:120, 2:40, 1:4}`.
- [ ] **Step 2:** run → FAIL. **Step 3:** implement. **Step 4:** run → PASS.
- [ ] **Step 5:** Commit `feat(engine): package grouping, version and remediation helpers`.

### Task 4: Analytics summary and narratives

**Files:**
- Create: `engine/analytics.py`, `engine/narratives.py`
- Test: `tests/engine/test_analytics.py`, `tests/engine/test_narratives.py`

**Interfaces:**
- `HostSummary` dataclass: `severity_counts:dict[int,int]` (keys 1–4), `total:int`, `unique_cves:int`, `indicators:dict[str,int]` keys `total, exploit, epss_gt_10, kev, malware, metasploit`, `age_buckets:list[tuple[str,int]]` (labels `"0–7 d","7–30 d","1–2 mo","2–6 mo","6–12 mo","1–2 yr","> 2 yr"` from Nessus `"0 - 7 days","7 - 30 days","30 - 60 days","60 - 180 days","180 - 365 days","365 - 730 days","730 days +"`), `older_than_year:int`, `median_patch_age_days:int|None`, `cvss_bins:dict[int,int]` (0–10 via `int(score)`), `top_priorities:list[Finding]` (6, by VPR desc, VPR None excluded), `groups:list[FindingGroup]`, `top_packages:list[FindingGroup]` (is_package, top 10 by size), `services:list[tuple[int,str,str]]` (unique port/proto/svc from services, port ≠ 0, sorted by port), `maturity:dict[str,int]` keys `Unproven, PoC, Functional, High`.
- `build_summary(host: HostData, reference_date: date) -> HostSummary`; reference date = `host.scan_start.date()` or today. Median patch age = element at index `n//2` of sorted day differences.
- `narratives`: `fmt_int(n)->str`, `fmt_pct(x)->str` (one decimal, e.g. `"94.9%"`), `number_word(n)->str` (one…ten else digits), and one function per section returning the caption: `indicators_text(s)`, `age_text(s)`, `cvss_text(s)`, `priorities_text(s)`, `packages_text(s)`, `services_text(s)`, `maturity_text(s)`.

- [ ] **Step 1: failing tests**
  - Golden summary for 10.0.10.30: `severity_counts == {1:11,2:215,3:567,4:133}`, `unique_cves == 3973`, indicators `{total:926, exploit:406, epss_gt_10:106, kev:51, malware:31, metasploit:17}`, age bucket counts `7–30 d:17, 1–2 mo:40, 2–6 mo:111, 6–12 mo:91, 1–2 yr:130, > 2 yr:536`, `older_than_year == 666`, `median_patch_age_days == 852`, `cvss_bins` `{2:2,3:9,4:20,5:101,6:94,7:374,8:193,9:126,10:7}`, maturity `{Unproven:562, PoC:292, Functional:35, High:36}`, 13 services, top package sizes start `[104, 79, 32, 26, 22]`.
  - Narratives, exact strings for golden: `indicators_text` == "Of 926 findings, 406 have a publicly available exploit and 51 are listed in the CISA Known Exploited Vulnerabilities (KEV) catalog, indicating active exploitation in the wild. Each indicator is counted independently."; `packages_text` == "Updating the ten packages below resolves 341 of 926 findings (37%). Updating the Unbreakable Enterprise kernel alone resolves 104 findings covering 1,123 CVEs."; `age_text` == "666 findings (72%) were published more than one year ago. The median age of available but unapplied patches is 852 days."; `cvss_text` == "Most findings fall within the 7.0–7.9 range (374 findings), and 133 findings score 9.0 or higher." (range = the fullest bin); `maturity_text` == "71 findings have an exploit rated Functional or High maturity."; `services_text` == "Nessus detected 13 open ports on this host."
  - Zero branches (synthetic): no KEV → indicators text contains "No findings on this host are listed in the CISA KEV catalog."; no findings → `packages_text` == "No package updates are required for this host."; no patch dates → age text omits the median sentence.
  - `priorities_text`: k KEV among top 6 → "The six findings with the highest Vulnerability Priority Rating (VPR). Three are listed in CISA KEV and should be remediated immediately." (k=0 → "None are listed in CISA KEV."; count word uses `number_word`, capitalised).
- [ ] **Step 2:** FAIL → **Step 3:** implement → **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(engine): host analytics and report narratives`.

### Task 5: Reconciliation

**Files:** Create `engine/validate.py`; Test `tests/engine/test_validate.py`

**Interfaces:**
- `ValidationResult(ok: bool, errors: list[str])`.
- `reconcile(host: HostData, summary: HostSummary) -> ValidationResult` checks: `raw_counts[s] == count(findings with severity s)` for s 1–4; `raw_counts[0] == len(services)`; `summary.severity_counts` equals the same; sum of group sizes == `len(findings)`; every finding object appears in exactly one group (by `id()`); `summary.total == len(findings)`.

- [ ] **Step 1:** tests: golden host → ok; tampered summary (drop one finding from a group) → `ok False` and an error naming the group key; tampered raw_counts → error "severity 4: xml=…, parsed=…".
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat(engine): per-host reconciliation`.

### Task 6: HTML templates and report context (new assessment)

**Files:**
- Create: `engine/render/context.py`, `engine/render/html.py`, `engine/render/templates/report.html.j2`, `templates/covers/a.html.j2`, `b.html.j2`, `c.html.j2`, `templates/partials/summary.html.j2`, `overview.html.j2`, `details.html.j2`, `appendix.html.j2`, `templates/report.css`, `engine/render/fonts/*`
- Test: `tests/engine/test_render_html.py`

**Interfaces:**
- `ReportContext` dataclass: `consultant_name:str, consultant_logo:str|None` (data URI), `client_name:str, client_logo:str|None, brand_color:str` (hex, default `#0B6E79`), `cover_image:str|None, cover:Literal["A","B","C"], doc_number:str|None, report_date:date, assessor:str|None, classification:str, server_name:str|None, host:HostData, summary:HostSummary, os_family:str, retest:RetestResult|None = None` (type from Task 11; use `Any` until then), `out_of_initial_scope:bool=False`.
- `render_report_html(ctx: ReportContext) -> str` (Jinja2 `Environment` with `autoescape=True`, `PackageLoader("nessus_report.engine.render")`); fonts and CSS inlined (fonts as base64 `@font-face`) so the HTML has zero external URLs.
- `build_filename(ip: str, server_name: str|None, retest: bool) -> str`.
- Detail block content per group (Critical/High only): title (`group.title`, for non-package `plugin_name`), severity badge, id line (`latest` advisory name in parentheses · CVEs (max 3 then "+N") · "Nessus plugin {id}"), metrics row (VPR, CVSS v3, EPSS, maturity, KEV date) — group-level values for multi-advisory groups as in `workflow-detail.html`; Installed vs Required table from `parse_should_be(latest.plugin_output)`; Exposure "Patch available since {date} ({days} days)."; Remediation text = `latest.solution` + command from `remediation_command` (if any); References = `latest.see_also`; Advisories list max 5 then "… N more (Appendix B)". Non-package groups also show `plugin_output` (truncated to 60 lines + "(output truncated — N more lines)").

- [ ] **Step 1: failing tests** (synthetic host built with conftest builder + golden variant):
  - `test_no_external_urls`: rendered HTML matches no `https?://` inside `src=`/`url(` (references text in body is allowed).
  - `test_headings_present`: contains each Global-Constraints heading for a new assessment except "Comparison with Initial Assessment".
  - `test_cover_variants`: cover A contains the IP in an element with class `cover-ip`; B contains `brand_color`; C without `cover_image` renders the light tint fallback (no `<img` with empty src).
  - `test_escapes_user_text`: client name `"<script>x</script>"` appears escaped.
  - `test_plugin_output_truncated` (Review Focus 4): 5,000-line output → 60 lines + "(output truncated — 4,940 more lines)".
  - `test_medium_not_in_details`: medium-only group appears in Appendix A table, not in Finding Details.
  - `test_filename` (Review Focus 3): `build_filename("10.1.1.5", "DB/Prod: main*", False) == "10.1.1.5_DB-Prod-main.pdf"`, `build_filename("10.1.1.5", None, True) == "10.1.1.5_Retest.pdf"`, `build_filename("10.1.1.5", "../../etc", False) == "10.1.1.5_etc.pdf"`.
- [ ] **Step 2:** FAIL. **Step 3:** implement templates following the mockups (copy layout/CSS, not data; English copy from `charts-v4.html`), A4 page CSS (`@page { size: A4; margin: 18mm 16mm 20mm }`, `page-break-before` per major section), download Archivo and IBM Plex Mono TTFs (OFL) into `fonts/` with `OFL.txt`. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(render): HTML report templates and context`.

### Task 7: PDF rendering and CLI

**Files:** Create `engine/render/pdf.py`, `cli.py`; Test `tests/engine/test_pdf.py`, `tests/test_cli.py`

**Interfaces:**
- `PdfRenderer` async context manager: `async with PdfRenderer() as r: await r.render(html: str, out: Path) -> int` (returns bytes written). One browser per renderer, new page per render, `page.set_content(html, wait_until="load")`, `page.pdf(format="A4", print_background=True, display_header_footer=True, footer_template=<page X of Y + classification>, margin as CSS)`. Writes to `out.with_suffix(".tmp")` then renames (no half-written PDFs).
- CLI: `nessus-report generate FILE.nessus --out DIR [--client-name TEXT] [--consultant-name TEXT] [--cover A|B|C] [--client-logo PATH] [--consultant-logo PATH] [--hosts IP,IP] [--names CSV]`. Runs parse → group/summary → reconcile → render with `asyncio.Semaphore(workers)` over a single `PdfRenderer` per worker; prints one line per host `OK|FAIL ip file|errors`; exit code 1 if any host failed validation (its PDF is not written).

- [ ] **Step 1:** tests: synthetic 2-host file → 2 PDFs, each starts with `b"%PDF"`, `pypdf` text of page 1 contains the IP and "Vulnerability Assessment Report"; host with tampered counts (monkeypatch `reconcile` to return not ok) → no PDF, exit code 1. Golden (skippable): `--hosts 10.0.10.30` produces a PDF whose extracted text contains "Exploitability Indicators", "926", "1,123".
- [ ] **Step 2:** FAIL. **Step 3:** implement; `playwright install chromium` documented in README for local dev. **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat: PDF renderer and CLI`. (Milestone: engine usable from CLI.)

### Task 8: Database models and session

**Files:** Create `db/models.py`, `db/session.py`; Test `tests/db/test_models.py`

**Interfaces:**
- Tables (SQLAlchemy 2 declarative):
  - `User(id, username unique, password_hash, is_admin bool, created_at)`
  - `Setting(key pk, value JSON)` — keys `consultant_name`, `consultant_logo_path`.
  - `Client(id, name unique, logo_path, brand_color default "#0B6E79", default_cover default "A", cover_image_path, created_at)`
  - `InventoryEntry(id, client_id fk cascade, ip, server_name, updated_at; unique(client_id, ip))`
  - `Request(id, client_id fk, kind "new"|"retest", parent_id fk Request nullable, ticket_no, requester, assessor, report_date, classification default "Confidential", cover nullable (override), nessus_scan_id nullable int, status, source_filename, nessus_path nullable, zip_path nullable, scan_start nullable, error nullable, created_at)`; status values `"draft","waiting_scan","importing","imported","generating","generated","archived","failed"`.
  - `Host(id, request_id fk cascade, name, ip, fqdn, os, server_name, selected bool default True, validation_ok bool, validation_errors JSON, data_gz LargeBinary; unique(request_id, name))`; helpers `Host.load() -> HostData` (zlib + json) and `Host.store(h: HostData)`.
  - `Report(id, host_id fk cascade, kind "new"|"retest", status "pending"|"running"|"done"|"failed", pdf_path nullable, size nullable, attempts int default 0, error nullable, created_at, finished_at)` — doubles as the job queue.
- `session.make_engine(db_path: Path)` enables WAL + `foreign_keys=ON`; `init_db(engine)` = `create_all`; `SessionLocal` factory.

- [ ] **Step 1:** tests: `Host.store/load` round-trip equals original `HostData`; deleting a Request cascades Hosts and Reports; unique `(client_id, ip)` enforced.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(db): models and session`.

### Task 9: Ingest and inventory services

**Files:** Create `services/ingest.py`, `services/inventory.py`; Test `tests/services/test_ingest.py`, `tests/services/test_inventory.py`

**Interfaces:**
- `ingest_file(session, request_id: int, path: Path) -> IngestResult(hosts: int, failed: list[str])`: sets request status `importing` → for each `HostData`: summary + reconcile, `Host.store`, `validation_ok/errors`, `server_name = resolve_server_name(session, client_id, ip, fqdn)`; sets `request.scan_start` (earliest host start); status `imported` (or `failed` with error if parse raises). If `settings.auto_delete_nessus` and `failed` empty → delete `path`, `request.nessus_path = None`.
- `resolve_server_name(session, client_id, ip, fqdn) -> str|None`: inventory → fqdn → None.
- `upsert_names(session, request_id, names: dict[str, str])`: sets `Host.server_name` by IP and upserts the client's inventory.
- `parse_bulk_names(text: str) -> dict[str,str]`: lines `IP<TAB or comma or ;>Name` (Excel paste), ignores blanks and lines without a valid IPv4/IPv6.
- `export_inventory_csv(session, client_id) -> str`, `import_inventory_csv(session, client_id, text) -> int`.

- [ ] **Step 1:** tests: synthetic 2-host file → 2 Host rows, `validation_ok` True, file deleted when auto-delete on and kept when off; inventory name beats fqdn; `parse_bulk_names("10.1.1.5\tDB Prod\n\nfoo\tbar\n10.1.1.6;Web")` → `{"10.1.1.5":"DB Prod","10.1.1.6":"Web"}`; corrupt XML → request `failed`, error stored, file kept.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(services): ingest and host inventory`.

### Task 10: Job queue, worker pool, generate & zip

**Files:** Create `worker/queue.py`, `worker/runner.py`, `services/generate.py`; Test `tests/worker/test_queue.py`, `tests/services/test_generate.py`

**Interfaces:**
- `queue.claim_next(session) -> Report|None`: atomically flips the oldest `pending` to `running` (`UPDATE … WHERE id = (SELECT id … LIMIT 1) AND status='pending' RETURNING id`), increments `attempts`. `complete(session, report_id, pdf_path, size)`, `fail(session, report_id, error)`. On startup `requeue_stale(session)` sets `running` → `pending` (jobs survive restarts).
- `generate.enqueue_request(session, request_id, host_ids: list[int]|None=None) -> int`: one `Report(kind=request.kind)` per selected, validation-ok host (replacing older rows for that host), status request `generating`.
- `generate.build_context_for_host(session, host_id) -> ReportContext` (loads settings, client, logos as data URIs, cover = request.cover or client.default_cover; for retest see Task 11).
- `generate.output_path(settings, request, host) -> Path` = `data_dir/output/{request_id}/{build_filename(...)}`.
- `WorkerPool(settings, session_factory)`: `start()` spawns `settings.workers` asyncio tasks each owning one `PdfRenderer`, looping `claim_next` → build context → render → `complete`/`fail`; sleeps 1 s when idle; `stop()` closes browsers. When a request has no pending/running reports left → status `generated` (or keep `generating` with failures visible).
- `generate.zip_request(session, request_id) -> Path` = `data_dir/output/{id}.zip` of all done PDFs; stores `zip_path`.

- [ ] **Step 1:** tests: two concurrent `claim_next` calls never return the same report; `requeue_stale` resets running; enqueue skips hosts with `validation_ok False` and `selected False`; end-to-end with synthetic file + `WorkerPool(workers=2)` → all reports `done`, PDFs exist, `zip_request` zip lists both file names.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(worker): job queue, worker pool, zip output`.

### Task 11: Retest comparison engine and retest report pages

**Files:** Create `engine/retest.py`, `templates/partials/retest.html.j2`; Modify `engine/render/html.py`, `report.html.j2`, `covers/*.j2`; Test `tests/engine/test_retest.py`, extend `tests/engine/test_render_html.py`

**Interfaces:**
- `GroupStatus(group: FindingGroup, status: Literal["fixed","partial","open"], fixed: int, total: int, remaining: list[Finding])`
- `NewFinding(finding: Finding, reason: Literal["published_after","not_detected"])`
- `RetestResult(statuses: list[GroupStatus], new: list[NewFinding], initial_counts: dict[int,int], retest_counts: dict[int,int], initial_kev: int, retest_kev: int, remediated_pct: float)` (`remediated_pct` = fixed initial findings / initial findings).
- `compare(initial: HostData, retest: HostData, initial_scan_date: date) -> RetestResult`: matching per finding by `match_key`; group status from initial groups (`fixed` if 0 remain, `open` if all remain, else `partial`); new = retest findings whose `match_key` is not in initial; `published_after` when `(vuln_pub_date or plugin_pub_date) > initial_scan_date`, else `not_detected`. Status list keeps initial-report order.
- Retest rendering: cover title "Vulnerability Assessment Report (Retest)"; "Comparison with Initial Assessment" page (initial vs retest severity counts + KEV, "{pct} of initial findings have been remediated." , stacked bars Fixed/Partially Fixed/Still Open/New per severity); status table of all initial groups with status pill; Finding Details only for `partial`/`open` (Critical/High, showing `remaining`) and `new` (Critical/High) with reason label "New – published after initial scan" / "New – not previously detected"; Fixed rows one line. Summary pages describe the retest scan.

- [ ] **Step 1: failing tests** (synthetic initial vs retest):
  - kernel group 2 advisories, one remains → `partial`, `fixed=1,total=2`; polkit gone → `fixed`; SSL plugin unchanged → `open`.
  - new item with `vuln_pub_date` after initial date → `published_after`; new item with older date → `not_detected`.
  - `remediated_pct` exact for the fixture (e.g. 2 of 4 → 50.0).
  - Render: retest HTML contains "(Retest)", "Comparison with Initial Assessment", "Partially Fixed (1/2)", "New – published after initial scan"; no detail block for the fixed polkit group.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(engine): retest comparison and retest report`.

### Task 12: Retest wiring in services

**Files:** Modify `services/generate.py`, `services/ingest.py`; Test `tests/services/test_retest_flow.py`

**Interfaces:**
- `build_context_for_host` for `kind="retest"`: parent host = same `ip` in `request.parent_id`'s hosts; if found → `compare(parent.load(), host.load(), parent_request.scan_start.date())`; if not → `out_of_initial_scope=True` (normal report with note "This host was not part of the initial assessment scope.").
- `missing_in_retest(session, request_id) -> list[str]`: parent IPs absent from retest (shown in UI as "Not scanned in retest").

- [ ] **Step 1:** tests: retest request → PDF text contains "(Retest)"; host absent in parent → out-of-scope note; parent IP absent in retest → listed by `missing_in_retest`; **Review Focus 5**: call `delete_request_files(parent)` (Task 13 stub acceptable via direct file removal) before generating the retest → comparison still produced.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat: retest flow`.

### Task 13: Storage management

**Files:** Create `services/storage.py`; Test `tests/services/test_storage.py`

**Interfaces:**
- `disk_usage(settings) -> DiskUsage(total, used, free, data_dir_bytes)` (via `shutil.disk_usage` + walk).
- `request_file_sizes(session, settings) -> list[tuple[Request, int]]` (requests with local files, largest first).
- `delete_request_files(session, settings, request_id) -> int` (bytes freed): removes `output/{id}/`, zip, nessus; clears paths; `Report.pdf_path=None`; status `archived`. DB rows and `Host.data_gz` stay.
- `delete_request(session, settings, request_id)`: files + rows (cascade). Refuses (raises `HasRetestsError`) if retests reference it unless `force=True`.
- `janitor(session, settings, now)`: removes `tmp/*` older than `tmp_ttl_days`; if `retention_days > 0`, `delete_request_files` for requests in status `generated` whose `zip` mtime older than that.

- [ ] **Step 1:** tests: freed bytes equals sizes written; host data still loads after `delete_request_files`; `delete_request` with a child retest raises without force; janitor respects TTL using a fake `now`.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(services): storage management`.

### Task 14: Nessus API client and watcher

**Files:** Create `integrations/nessus.py`, `integrations/watcher.py`; Test `tests/integrations/test_nessus.py` (httpx `MockTransport`)

**Interfaces:**
- `NessusClient(base_url, access_key, secret_key, verify=False, transport=None)`: header `X-ApiKeys: accessKey=…; secretKey=…`; `list_scans() -> list[ScanInfo(id:int, name:str, status:str, folder_id:int, last_modified:datetime)]` (`GET /scans`); `export_nessus(scan_id, dest: Path, poll=5.0, timeout=1800) -> Path` (`POST /scans/{id}/export {"format":"nessus"}` → poll `GET /scans/{id}/export/{file}/status` until `ready`, raise on `error` or timeout → stream `GET …/download` to `dest` in chunks).
- `watch_once(session, settings, client) -> list[int]` (ingested request ids): for requests `waiting_scan` with `nessus_scan_id`, if scan status `completed` → export to `data_dir/uploads/{id}.nessus` → `ingest_file`. Runs every 60 s from the app lifespan when Nessus settings exist.

- [ ] **Step 1:** tests with mocked responses: status sequence `loading, loading, ready` → file written with mocked bytes; `error` → raises `NessusExportError`; watcher ingests only `completed` scans.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(integrations): Nessus export client and watcher`.

### Task 15: Web app — auth, settings, clients, inventory

**Files:** Create `web/app.py`, `web/auth.py`, `web/routes/{auth,settings,clients,inventory}.py`, `web/templates/{base,login,setup,settings,clients_list,client_form,inventory}.html`, `web/static/app.css`; Test `tests/web/test_auth.py`, `tests/web/test_clients.py`

**Interfaces:**
- `create_app(settings) -> FastAPI`; lifespan: init DB, `requeue_stale`, start `WorkerPool`, start watcher + janitor (hourly) tasks.
- Auth: session cookie via `SessionMiddleware(secret_key, https_only=False, same_site="strict")`; argon2 hashes; `/setup` only when no users exist (creates admin); dependency `require_user`; admin-only `/settings` (consultant name/logo, users add/delete). CSRF: per-session token hidden field checked on every POST.
- Clients CRUD at `/clients` (logo/cover image upload: PNG/JPG, ≤ 5 MB, stored `data_dir/assets/`), inventory at `/clients/{id}/inventory` (edit table, paste box using `parse_bulk_names`, CSV import/export).
- UI copy: plain English, sentence case.

- [ ] **Step 1:** tests (FastAPI `TestClient`): unauthenticated `/clients` → 303 to `/login`; setup creates admin then `/setup` returns 404; POST without CSRF → 403; client create with SVG logo → 400; client CRUD round trip; inventory CSV export→import idempotent.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(web): auth, settings, clients, inventory`.

### Task 16: Web app — requests, host review, generate, downloads, storage

**Files:** Create `web/routes/{requests,storage}.py`, `web/templates/{dashboard,request_form,request_detail,storage}.html`; Test `tests/web/test_requests.py`

**Interfaces / pages:**
- `/` dashboard: requests table (client, kind, ticket, status, hosts, created) + disk usage bar.
- `/requests/new`: kind (New assessment / Retest + parent select limited to same client), client, ticket, requester, assessor, report date, classification, cover override; source: upload `.nessus` (streamed to disk in 1 MB chunks, size limit) or Nessus scan select (from `list_scans`, sets `waiting_scan`).
- `/requests/{id}`: host review table (IP, FQDN, OS, server name input, selected checkbox, validation status with errors), bulk paste names, "Save names" (→ `upsert_names`), "Generate selected" (→ `enqueue_request`), per-host "Regenerate", progress via `GET /requests/{id}/status` JSON polled every 2 s by a small inline script, list of PDFs with download links, "Download ZIP", "Delete local files" (confirm), "Delete request" (confirm; mentions retest impact), retest: "Not scanned in retest" list.
- `/requests/{id}/edit` update metadata; `/storage`: disk usage + `request_file_sizes` + bulk delete files.
- Downloads served only for files under `data_dir/output` (resolve + `is_relative_to` check).

- [ ] **Step 1:** tests: upload synthetic file → hosts listed; save names updates inventory; generate → reports pending (worker disabled in test, then run one `claim_next` cycle manually) → download returns `application/pdf`; path traversal `GET /files/../../etc/passwd` → 404; delete files → status archived and host table still shows.
- [ ] **Step 2–4:** FAIL → implement → PASS. **Step 5:** Commit `feat(web): requests, generation, downloads, storage`.

### Task 17: Docker packaging and README

**Files:** Create `Dockerfile`, `docker-compose.yml`, `.env.example`, `README.md`, `.dockerignore`; Test: manual verification steps below.

- [ ] **Step 1:** `Dockerfile`: `FROM mcr.microsoft.com/playwright/python:v<pinned>-jammy` (pin the same Playwright version as `pyproject`), `--platform=linux/amd64`, non-root user, `pip install .`, `CMD uvicorn nessus_report.web.app:app_factory --factory --host 0.0.0.0 --port 8080`, `HEALTHCHECK` on `/healthz` (add route returning 200).
- [ ] **Step 2:** `docker-compose.yml`: service `nessus-report`, `ports: ["${BIND_ADDR:-0.0.0.0}:8080:8080"]`, `volumes: ["./data:/data"]`, `env_file: .env`, `mem_limit: 12g`, `restart: unless-stopped`, `shm_size: 1gb` (Chromium).
- [ ] **Step 3:** `.env.example` with every `Settings` field and comments (`SECRET_KEY` generation command, `WORKERS=4`, Nessus URL/keys optional, `BIND_ADDR` = Tailscale IP recommendation).
- [ ] **Step 4:** README: deploy (`cp .env.example .env` → edit → `docker compose up -d --build` → open `http://<mini-pc>:8080/setup`), update (`git pull && docker compose up -d --build`), backup (`./data`), CLI usage, golden tests (`NESSUS_GOLDEN_FIXTURE=… pytest`), note to rotate the Nessus API key used during design.
- [ ] **Step 5: verify** `docker compose up -d --build` → `curl -fsS localhost:8080/healthz` → 200; create admin, client, upload `scan.nessus`, generate 10 hosts, download ZIP, open one PDF and compare visually with the mockups; record wall time for 177 hosts with 4 workers in README.
- [ ] **Step 6:** Commit `chore: docker packaging and docs`.

---

## Self-review notes

- Spec coverage: §5 modules → Tasks 2–16; §6 report → Tasks 4, 6; §6a retest → Tasks 11–12; §7 accuracy → Tasks 2–5 (+ golden); §8 CRUD/flow → Tasks 9, 15, 16; §9 storage → Task 13; §10 security → Tasks 2 (defusedxml), 6 (escaping), 15 (auth/CSRF/uploads), 16 (path checks); §11 deploy → Task 17. Nessus pull → Task 14.
- Golden values were computed from `scan.nessus` during design (median patch age 852 days relative to scan start 2026-11-09; kernel unique CVEs 1,123).
