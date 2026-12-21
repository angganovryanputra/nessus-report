from __future__ import annotations

import asyncio
import ipaddress
import zipfile
from datetime import date
from pathlib import Path

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, undefer

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, Report, Request, Setting
from nessus_report.engine.analytics import build_summary
from nessus_report.engine.models import HostData
from nessus_report.engine.remediation import os_family
from nessus_report.engine.render.assets import default_consultant_logo_uri, logo_data_uri
from nessus_report.engine.render.context import (
    CONSULTANT_DEFAULT,
    DEFAULT_BRAND,
    ReportContext,
    build_filename,
)
from nessus_report.engine.render.html import render_rollup_html
from nessus_report.engine.render.pdf import PdfRenderer, rollup_outlines
from nessus_report.engine.render.views_rollup import RollupContext
from nessus_report.engine.retest import compare
from nessus_report.engine.rollup import build_rollup
from nessus_report.engine.validate import reconcile
from nessus_report.services.clients import format_doc_number
from nessus_report.services.inventory import _norm
from nessus_report.services.storage import invalidate_disk_usage_cache


class ReportValidationError(Exception):
    """The host data no longer reconciles with its computed summary: no PDF is produced."""


def enqueue_request(session: Session, request_id: int, host_ids: list[int] | None = None) -> int:
    """One pending Report per selected, validation-ok host; older rows for them are replaced."""
    request = session.get(Request, request_id)
    q = select(Host).where(Host.request_id == request_id, Host.selected.is_(True),
                           Host.validation_ok.is_(True))
    if host_ids is not None:
        q = q.where(Host.id.in_(host_ids))
    hosts = session.scalars(q.order_by(Host.id)).all()
    running = set(session.scalars(
        select(Report.host_id).where(Report.host_id.in_([h.id for h in hosts]),
                                     Report.status == "running")).all()) if hosts else set()
    hosts = [h for h in hosts if h.id not in running]
    if not hosts:
        return 0  # nothing qualifies: leave the request status untouched
    ids = [h.id for h in hosts]
    to_unlink: list[Path] = []
    for old in session.scalars(
        select(Report).where(Report.host_id.in_(ids), Report.status != "running")
    ).all():
        if old.status == "done" and old.pdf_path:
            to_unlink.append(Path(old.pdf_path))
    for stale in (request.zip_path, request.rollup_pdf_path):
        if stale:
            to_unlink.append(Path(stale))
    session.execute(delete(Report).where(Report.host_id.in_(ids), Report.status != "running"))
    for h in hosts:
        session.add(Report(host_id=h.id, kind=request.kind, status="pending"))
    request.status = "generating"
    request.zip_path = None
    request.rollup_pdf_path = None
    session.commit()
    for p in to_unlink:
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
    from nessus_report.worker.runner import notify_pools
    notify_pools()
    return len(hosts)


def _setting(session: Session, key: str):
    row = session.get(Setting, key)
    return row.value if row else None


def _logo(settings: Settings, rel: str | None) -> str | None:
    if not rel:
        return None
    p = Path(rel)
    if not p.is_absolute():
        p = settings.data_dir / "assets" / p
    try:
        return logo_data_uri(p)
    except (OSError, ValueError):
        return None  # a missing/invalid logo must not fail the report


def _key(ip: str) -> str:
    return _norm(ip) or ip.strip()


def _parent_scan_date(session: Session, parent: Request) -> date:
    """Initial scan date: request.scan_start, else earliest host scan_start, else created_at."""
    if parent.scan_start is not None:
        return parent.scan_start.date()
    starts = []
    for h in session.scalars(
        select(Host)
        .options(undefer(Host.data_gz))
        .where(Host.request_id == parent.id)
        .order_by(Host.id)
    ):
        try:
            sd = h.load().scan_start
        except Exception:  # an unreadable parent host must not break the retest
            continue
        if sd is not None:
            starts.append(sd)
    if starts:
        resolved = min(starts).date()
        # Cache onto parent.scan_start? No, keep DB clean unless needed; single undefer query is fast.
        return resolved
    return parent.created_at.date()


def _retest_fields(session: Session, request: Request, host: Host, hd: HostData | None = None) -> dict:
    """Retest comparison fields: `retest` when the parent has this IP, else out-of-scope flag."""
    if request.kind != "retest" or request.parent_id is None:
        return {}
    parent = session.get(Request, request.parent_id)
    if parent is None:
        return {"out_of_initial_scope": True}
    want = _key(host.ip)
    # Query only (id, ip) to avoid pulling every parent Host.data_gz BLOB from SQLite.
    match_id = next(
        (hid for hid, hip in session.execute(
            select(Host.id, Host.ip).where(Host.request_id == parent.id).order_by(Host.id))
         if _key(hip) == want),
        None,
    )
    if match_id is None:
        return {"out_of_initial_scope": True}
    match = session.get(Host, match_id)
    return {"retest": compare(match.load(), hd if hd is not None else host.load(), _parent_scan_date(session, parent))}


def missing_in_retest(session: Session, request_id: int) -> list[str]:
    """Parent IPs with no host in this retest request (sorted); [] for non-retest requests."""
    request = session.get(Request, request_id)
    if request is None or request.kind != "retest" or request.parent_id is None:
        return []
    have = {_key(ip) for ip in session.scalars(select(Host.ip).where(Host.request_id == request_id))}
    parent_ips = {_key(ip) for ip in session.scalars(
        select(Host.ip).where(Host.request_id == request.parent_id))}
    return sorted(parent_ips - have, key=_ip_sort)


def _ip_sort(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0, ip)


def build_context_for_host(session: Session, host_id: int, settings: Settings) -> ReportContext:
    host = session.get(Host, host_id)
    request = session.get(Request, host.request_id)
    client = session.get(Client, request.client_id)
    hd = host.load()
    summary = build_summary(hd)
    check = reconcile(hd, summary)
    if not check.ok:
        raise ReportValidationError(
            "Report not generated: host data failed validation (" + "; ".join(check.errors)
            + ").")
    host_ids = list(session.scalars(
        select(Host.id).where(Host.request_id == request.id).order_by(Host.id)))
    seq = host_ids.index(host.id) + 1
    report_date = request.report_date or date.today()
    cname = _setting(session, "consultant_name") or CONSULTANT_DEFAULT
    clogo = _logo(settings, _setting(session, "consultant_logo_path")) or default_consultant_logo_uri(cname)
    return ReportContext(
        consultant_name=cname,
        consultant_logo=clogo,
        client_name=client.name,
        client_logo=_logo(settings, client.logo_path),
        brand_color=request.cover_color or client.brand_color or DEFAULT_BRAND,
        cover_image=_logo(settings, client.cover_image_path),
        cover=request.cover or client.default_cover or "A",
        doc_number=format_doc_number(
            client.doc_number_pattern, request.ticket_no or "", host.ip, report_date, seq) or None,
        report_date=report_date,
        report_title=client.report_title,
        footer_text=client.footer_text,
        requester=request.requester or None,
        report_name=request.source_filename or request.ticket_no or None,
        assessor=request.assessor or None,
        classification=request.classification or "Confidential",
        server_name=host.server_name,
        host=hd,
        summary=summary,
        os_family=os_family(hd.os),
        language=request.report_language or client.report_language or "en",
        **_retest_fields(session, request, host, hd),
    )


def sample_context(client: Client, consultant_name: str, consultant_logo: str | None,
                   client_logo: str | None, cover_image: str | None,
                   cover: str, language: str | None = None,
                   brand_color: str | None = None) -> ReportContext:
    """Context for the client page cover preview: saved client settings, a fixed sample host."""
    host = HostData(name="sample01", ip="10.0.0.10", fqdn="sample01.example.internal", os="Linux")
    today = date.today()
    return ReportContext(
        consultant_name=consultant_name,
        consultant_logo=consultant_logo or default_consultant_logo_uri(consultant_name),
        client_name=client.name,
        client_logo=client_logo,
        brand_color=brand_color or client.brand_color or DEFAULT_BRAND,
        cover_image=cover_image,
        cover=cover,
        doc_number=format_doc_number(client.doc_number_pattern, "TICKET", host.ip, today, 1)
        or None,
        report_date=today,
        report_title=client.report_title,
        footer_text=client.footer_text,
        assessor=None,
        classification=client.default_classification or "Confidential",
        server_name="SAMPLE-01",
        host=host,
        summary=build_summary(host),
        os_family=os_family(host.os),
        language=language or client.report_language or "en",
    )


def output_path(settings: Settings, request: Request, host: Host, session: Session) -> Path:
    """Per-request unique PDF path across all hosts ordered by id."""
    retest = request.kind == "retest"
    rows = session.execute(
        select(Host.id, Host.ip, Host.server_name)
        .where(Host.request_id == request.id, Host.id <= host.id)
        .order_by(Host.id)
    ).all()
    used: set[str] = set()
    assigned = build_filename(host.ip, host.server_name, retest)
    for hid, hip, hsn in rows:
        base = build_filename(hip, hsn, retest)
        cand = base
        if cand in used:
            stem = base[:-4]
            cand = f"{stem}_h{hid}.pdf"
            k = 2
            while cand in used:
                cand = f"{stem}_h{hid}_{k}.pdf"
                k += 1
        used.add(cand)
        if hid == host.id:
            assigned = cand
    return settings.data_dir / "output" / str(request.id) / assigned


def finalize_if_done(session: Session, request_id: int, commit: bool = True) -> bool:
    """Request becomes `generated` once no report is pending/running (failures stay visible).

    Workers call this with `commit=False` inside the transaction that finishes a report, so
    the last report and the request status are committed together (no window in which no
    report is open but the request is still `generating`).
    """
    request = session.get(Request, request_id, populate_existing=True)
    if request is None or request.status != "generating":
        return False
    open_n = session.scalar(
        select(func.count()).select_from(Report).join(Host, Host.id == Report.host_id)
        .where(Host.request_id == request_id, Report.status.in_(("pending", "running"))))
    if open_n:
        return False
    request.status = "generated"
    if commit:
        session.commit()
    return True


def zip_request(session: Session, request_id: int, settings: Settings) -> Path:
    request = session.get(Request, request_id)
    reports = session.scalars(
        select(Report).join(Host, Host.id == Report.host_id)
        .where(
            Host.request_id == request_id,
            Report.status == "done",
            Report.pdf_path.is_not(None),
        )
        .order_by(Report.id)
    ).all()
    out_dir = settings.data_dir / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    zpath = out_dir / f"{request_id}.zip"
    tmp = zpath.with_suffix(".zip.tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as zf:
            for r in reports:
                if not r.pdf_path:
                    continue
                p = Path(r.pdf_path)
                if p.is_file():
                    zf.write(p, arcname=p.name)
            if request.rollup_pdf_path:
                rp = Path(request.rollup_pdf_path)
                if rp.is_file():
                    zf.write(rp, arcname=rp.name)
        tmp.replace(zpath)
    finally:
        tmp.unlink(missing_ok=True)
    request.zip_path = str(zpath)
    session.commit()
    return zpath


def build_rollup_context(session: Session, request_id: int, settings: Settings) -> RollupContext:
    """Build consolidated multi-host Executive Roll-Up context from DB snapshots."""
    request = session.get(Request, request_id)
    if request is None:
        raise LookupError(f"request {request_id} not found")
    client = session.get(Client, request.client_id)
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

    is_retest = request.kind == "retest"
    parent_hosts: dict[str, HostData] = {}
    parent_date = date.today()
    if is_retest and request.parent_id is not None:
        parent = session.get(Request, request.parent_id)
        if parent is not None:
            parent_date = _parent_scan_date(session, parent)
            for ph in session.scalars(
                select(Host)
                .options(undefer(Host.data_gz))
                .where(Host.request_id == parent.id)
                .order_by(Host.id)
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
    summary = build_rollup(hosts_data, missing=missing, is_retest=is_retest)

    report_date = request.report_date or date.today()
    cname = _setting(session, "consultant_name") or CONSULTANT_DEFAULT
    clogo = _logo(settings, _setting(session, "consultant_logo_path")) or default_consultant_logo_uri(cname)
    return RollupContext(
        consultant_name=cname,
        consultant_logo=clogo,
        client_name=client.name,
        client_logo=_logo(settings, client.logo_path),
        brand_color=request.cover_color or client.brand_color or DEFAULT_BRAND,
        cover_image=_logo(settings, client.cover_image_path),
        cover=request.cover or client.default_cover or "A",
        ticket_no=request.ticket_no or "",
        doc_number=format_doc_number(
            client.doc_number_pattern, request.ticket_no or "", "SUMMARY", report_date, 0
        ) or None,
        report_date=report_date,
        report_title=client.report_title,
        footer_text=client.footer_text,
        requester=request.requester,
        assessor=request.assessor,
        classification=request.classification or client.default_classification or "Confidential",
        language=request.report_language or client.report_language or "en",
        summary=summary,
    )


async def generate_rollup_pdf(
    session: Session,
    request_id: int,
    settings: Settings,
    renderer: PdfRenderer | None = None,
) -> Path:
    """Render consolidated multi-host Executive Roll-Up PDF and record its path."""
    rctx = build_rollup_context(session, request_id, settings)
    cover_html, body_html = await asyncio.to_thread(render_rollup_html, rctx)
    fname = "00_Executive_Summary_Retest.pdf" if rctx.summary.is_retest else "00_Executive_Summary.pdf"
    out = settings.data_dir / "output" / str(request_id) / fname
    outlines = rollup_outlines(rctx.language, rctx.summary.is_retest)
    metadata = {
        "/Title": f"{rctx.report_title or 'Executive Portfolio Summary'} — {rctx.client_name}",
        "/Author": rctx.assessor or rctx.consultant_name,
        "/Subject": f"{rctx.ticket_no} ({rctx.classification})",
    }

    if renderer is not None:
        await renderer.render(
            body_html, out,
            classification=rctx.classification,
            footer=rctx.footer_text,
            cover_html=cover_html,
            header_left=rctx.client_name,
            header_right=rctx.ticket_no,
            lang=rctx.language,
            outlines=outlines,
            metadata=metadata,
            header_logos=(rctx.consultant_logo, rctx.client_logo),
        )
    else:
        async with PdfRenderer(max_concurrent=1, idle_timeout=0, lazy=False) as own:
            await own.render(
                body_html, out,
                classification=rctx.classification,
                footer=rctx.footer_text,
                cover_html=cover_html,
                header_left=rctx.client_name,
                header_right=rctx.ticket_no,
                lang=rctx.language,
                outlines=outlines,
                metadata=metadata,
                header_logos=(rctx.consultant_logo, rctx.client_logo),
            )

    req = session.get(Request, request_id)
    if req is not None:
        req.rollup_pdf_path = str(out)
        req.zip_path = None  # force ZIP rebuild so 00_Executive_Summary PDF is included
        session.commit()
    invalidate_disk_usage_cache(settings.data_dir)
    return out
