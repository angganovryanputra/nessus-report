"""Excel (.xlsx) and CSV Findings Remediation Tracker exports."""
from __future__ import annotations

import csv
import io
import re
from collections import Counter
from datetime import date, timedelta

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from sqlalchemy import select
from sqlalchemy.orm import Session, undefer

from nessus_report.db.models import Client, Host, Request
from nessus_report.engine.analytics import DEFAULT_SLA_DAYS
from nessus_report.engine.models import HostData
from nessus_report.engine.retest import compare
from nessus_report.engine.rollup import build_rollup
from nessus_report.services.generate import _key, _parent_scan_date, missing_in_retest

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_SEV_NAMES = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}


def _safe_cell(val):
    """Strip XML-illegal control characters and neutralize spreadsheet formulas."""
    if not isinstance(val, str):
        return val
    cleaned = _CTRL_CHARS.sub("", val)
    stripped = cleaned.lstrip()
    if cleaned.startswith(_FORMULA_PREFIXES) or stripped.startswith(("=", "+", "-", "@")):
        return "'" + cleaned
    return cleaned


def _sla_info(severity: int, is_kev: bool, vpr: float | None, base_date: date) -> tuple[str, date]:
    if is_kev or (vpr is not None and vpr >= 9.0):
        return "Immediate (72h)", base_date + timedelta(days=3)
    if severity == 4:
        return f"Critical ({DEFAULT_SLA_DAYS['critical']}d)", base_date + timedelta(days=DEFAULT_SLA_DAYS["critical"])
    if severity == 3:
        return f"High ({DEFAULT_SLA_DAYS['high']}d)", base_date + timedelta(days=DEFAULT_SLA_DAYS["high"])
    if severity == 2:
        return f"Medium ({DEFAULT_SLA_DAYS['medium']}d)", base_date + timedelta(days=DEFAULT_SLA_DAYS["medium"])
    return f"Low ({DEFAULT_SLA_DAYS['low']}d)", base_date + timedelta(days=DEFAULT_SLA_DAYS["low"])


def _retest_status_map(comp) -> tuple[Counter[tuple[int, int, str]], Counter[tuple[int, int, str]]]:
    if comp is None:
        return Counter(), Counter()
    new_counts = Counter(nf.finding.match_key for nf in comp.new)
    partial_counts = Counter(
        f.match_key
        for st in comp.statuses
        if st.status == "partial"
        for f in st.remaining
    )
    return new_counts, partial_counts


def _load_export_bundle(session: Session, request_id: int):
    req = session.get(Request, request_id)
    if req is None:
        raise LookupError(f"request {request_id} not found")
    client = session.get(Client, req.client_id)
    hosts = list(session.scalars(
        select(Host).options(undefer(Host.data_gz))
        .where(Host.request_id == request_id, Host.validation_ok.is_(True), Host.selected.is_(True))
        .order_by(Host.id)
    ))
    if not hosts:
        hosts = list(session.scalars(
            select(Host).options(undefer(Host.data_gz))
            .where(Host.request_id == request_id, Host.validation_ok.is_(True))
            .order_by(Host.id)
        ))
    if not hosts:
        raise LookupError(f"request {request_id} has no validated hosts")

    is_retest = req.kind == "retest"
    parent_hosts: dict[str, HostData] = {}
    parent_date = date.today()
    if is_retest and req.parent_id is not None:
        parent = session.get(Request, req.parent_id)
        if parent is not None:
            parent_date = _parent_scan_date(session, parent)
            for ph in session.scalars(
                select(Host).options(undefer(Host.data_gz)).where(Host.request_id == parent.id)
            ):
                parent_hosts[_key(ph.ip)] = ph.load()

    hosts_data = []
    for h in hosts:
        hd = h.load()
        comp = None
        if is_retest and _key(h.ip) in parent_hosts:
            comp = compare(parent_hosts[_key(h.ip)], hd, parent_date)
        hosts_data.append((h.server_name, hd, comp))

    missing = [(ip, None) for ip in missing_in_retest(session, request_id)] if is_retest else []
    rollup = build_rollup(hosts_data, missing=missing, is_retest=is_retest)
    return req, client, hosts_data, rollup


def _tracker_headers(is_retest: bool) -> list[str]:
    cols = [
        "Host IP", "Server Name", "Severity", "Plugin ID", "Title",
        "CVSS v3", "VPR", "CISA KEV", "CVEs", "Ports / Services",
        "SLA Tier", "SLA Due Date",
    ]
    if is_retest:
        cols.append("Retest Status")
    cols.extend(["Remediation Summary", "Owner", "Remediation Status", "Notes"])
    return cols


def _tracker_rows(req: Request, hosts_data) -> list[list]:
    base_date = req.report_date or date.today()
    is_retest = req.kind == "retest"
    items: list[tuple[tuple, list]] = []

    for server_name, hd, comp in hosts_data:
        new_counts, partial_counts = _retest_status_map(comp)
        for f in hd.findings:
            if f.severity < 1:
                continue
            is_kev = f.kev_date is not None
            sla_tier, due_date = _sla_info(f.severity, is_kev, f.vpr, base_date)
            port_txt = f"{f.port}/{f.protocol}" + (f" ({f.svc_name})" if f.svc_name else "")
            remed = " ".join((f.solution or f.synopsis or "").split())[:500]
            cves = ", ".join(f.cves[:10]) + (f" (+{len(f.cves) - 10})" if len(f.cves) > 10 else "")
            row = [
                _safe_cell(hd.ip),
                _safe_cell(server_name or hd.fqdn or hd.name or ""),
                _SEV_NAMES.get(f.severity, str(f.severity)),
                f.plugin_id,
                _safe_cell(f.plugin_name),
                round(f.best_cvss[0], 1) if f.best_cvss[0] is not None else "",
                round(f.vpr, 1) if f.vpr is not None else "",
                "Yes" if is_kev else "No",
                _safe_cell(cves),
                _safe_cell(port_txt),
                sla_tier,
                due_date.isoformat(),
            ]
            if is_retest:
                mk = f.match_key
                if comp is None:
                    st = "Out of Initial Scope"
                elif new_counts.get(mk, 0) > 0:
                    new_counts[mk] -= 1
                    st = "New"
                elif partial_counts.get(mk, 0) > 0:
                    partial_counts[mk] -= 1
                    st = "Partially Fixed"
                else:
                    st = "Still Open"
                row.append(st)
            row.extend([_safe_cell(remed), "", "", ""])
            sort_key = (
                -f.severity,
                -(1 if is_kev else 0),
                -(f.vpr if f.vpr is not None else -1.0),
                hd.ip,
                f.plugin_id,
            )
            items.append((sort_key, row))

    items.sort(key=lambda pair: pair[0])
    return [row for _, row in items]


_HDR_FILL = PatternFill(start_color="0F1E2E", end_color="0F1E2E", fill_type="solid")
_HDR_FONT = Font(bold=True, color="FFFFFF")
_HDR_ALIGN = Alignment(vertical="center")
_BOLD_FONT = Font(bold=True)


def _header_row(ws, values: list[str]) -> list[WriteOnlyCell]:
    cells = []
    for val in values:
        cell = WriteOnlyCell(ws, value=val)
        cell.fill = _HDR_FILL
        cell.font = _HDR_FONT
        cell.alignment = _HDR_ALIGN
        cells.append(cell)
    return cells


def _set_col_widths(ws, rows: list[list], col_count: int, max_width: int = 52) -> None:
    widths = [10] * col_count
    for row in rows:
        for idx, val in enumerate(row[:col_count]):
            if val is not None:
                widths[idx] = max(widths[idx], min(max_width, len(str(val)) + 2))
    for idx, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(idx)].width = width


def export_request_xlsx(session: Session, request_id: int) -> bytes:
    """Build a multi-sheet styled Excel workbook (Executive Summary + Findings Tracker)."""
    req, client, hosts_data, rollup = _load_export_bundle(session, request_id)
    wb = Workbook(write_only=True)

    # Sheet 1: Executive Summary
    ws_sum = wb.create_sheet("Executive Summary")
    meta_rows = [
        ("Client", _safe_cell(client.name)),
        ("Ticket / Doc No", _safe_cell(req.ticket_no)),
        ("Kind", "Retest" if rollup.is_retest else "Initial Assessment"),
        ("Report Date", (req.report_date or date.today()).isoformat()),
        ("Classification", _safe_cell(req.classification)),
        ("Requester", _safe_cell(req.requester)),
        ("Assessor", _safe_cell(req.assessor)),
        ("Portfolio Risk Grade", f"{rollup.portfolio_grade} ({rollup.portfolio_score}/100)"),
        ("Hosts Scanned", f"{rollup.total_hosts} ({rollup.credentialed_hosts} credentialed)"),
        ("Totals (Crit / High / Med / Low)", f"{rollup.total_crit} / {rollup.total_high} / {rollup.total_med} / {rollup.total_low}"),
        ("Unique CVEs / CISA KEV", f"{rollup.unique_cves} / {rollup.total_kev}"),
    ]
    host_headers = [
        "Host IP", "Server Name", "OS", "Credentialed", "Risk Grade", "Risk Score",
        "Critical", "High", "Medium", "Low", "Max VPR", "CISA KEV",
    ]
    host_rows_data = [
        [
            _safe_cell(hr.ip),
            _safe_cell(hr.server_name or ""),
            hr.os_family.upper(),
            "Yes" if hr.credentialed else "No",
            hr.risk_grade,
            hr.risk_score,
            hr.crit,
            hr.high,
            hr.med,
            hr.low,
            round(hr.max_vpr, 1) if hr.max_vpr is not None else "",
            hr.kev_count,
        ]
        for hr in rollup.host_rows
    ]
    _set_col_widths(ws_sum, [[k, v] for k, v in meta_rows] + [host_headers] + host_rows_data, len(host_headers))

    title_cell = WriteOnlyCell(ws_sum, value=_safe_cell("Assessment Executive Summary"))
    title_cell.font = Font(bold=True, size=14, color="0F1E2E")
    ws_sum.append([title_cell])
    for k, v in meta_rows:
        kc = WriteOnlyCell(ws_sum, value=k)
        kc.font = _BOLD_FONT
        ws_sum.append([kc, v])
    ws_sum.append([])
    ws_sum.append(_header_row(ws_sum, host_headers))
    for row in host_rows_data:
        ws_sum.append(row)

    # Sheet 2: Findings Tracker (streamed in write-only mode for low RAM)
    ws_tr = wb.create_sheet("Findings Tracker")
    headers = _tracker_headers(rollup.is_retest)
    tracker_rows = _tracker_rows(req, hosts_data)
    _set_col_widths(ws_tr, [headers] + tracker_rows, len(headers))
    ws_tr.freeze_panes = "A2"
    ws_tr.append(_header_row(ws_tr, headers))
    for r in tracker_rows:
        ws_tr.append(r)
    last_row = max(1, 1 + len(tracker_rows))
    ws_tr.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{last_row}"

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def export_request_csv(session: Session, request_id: int) -> bytes:
    """Build UTF-8 BOM CSV of the Findings Tracker with spreadsheet formula safety."""
    req, _client, hosts_data, rollup = _load_export_bundle(session, request_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_tracker_headers(rollup.is_retest))
    for r in _tracker_rows(req, hosts_data):
        writer.writerow(r)
    return buf.getvalue().encode("utf-8-sig")
