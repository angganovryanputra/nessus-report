"""Requests: create/edit, upload or linked scan, host review, generate, downloads, delete."""
from __future__ import annotations

import asyncio
import logging
import re
import threading
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import BinaryIO

from fastapi import (
    APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile,
)
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, Report, User
from nessus_report.db.models import Request as Req
from nessus_report.integrations.nessus import NessusError
from nessus_report.integrations.watcher import watch_once
from nessus_report.services.clients import COVERS
from nessus_report.services.host_select import filter_hosts, match_hosts, parse_ip_spec
from nessus_report.services.generate import enqueue_request, missing_in_retest, zip_request
from nessus_report.services.ingest import ingest_file
from nessus_report.services.inventory import parse_bulk_names, set_client_names, upsert_names
from nessus_report.services.nessus_conn import NessusConn, open_client, resolve_conn
from nessus_report.services.storage import (
    HasRetestsError, RequestBusyError, delete_request, delete_request_files, disk_usage,
)
from nessus_report.web.auth import DEFAULT_MAX_FIELDS, flash, get_session, require_user
from nessus_report.web.templating import localtime, render

log = logging.getLogger(__name__)
router = APIRouter()

CHUNK = 1024 * 1024
BUSY_MESSAGE = "This request is still being processed. Try again when it finishes."
BUSY = ("importing", "generating")
PARENT_STATUSES = ("imported", "generated", "archived")
UPLOAD_STATUSES = ("draft", "failed", "waiting_scan")
GENERATE_STATUSES = ("imported", "generating", "generated", "archived")
POLL_STATUSES = ("waiting_scan", "importing", "generating")
ALLOWED_EXT = (".nessus", ".xml")
KINDS = {"new": "New assessment", "retest": "Retest"}
STATUS_LABELS = {
    "draft": "Draft", "waiting_scan": "Waiting for scan", "importing": "Importing",
    "imported": "Ready for review", "generating": "Generating", "generated": "Generated",
    "archived": "Archived", "failed": "Failed",
}
UPLOAD_PATHS = r"/requests(/\d+/upload)?"  # the only routes that accept a .nessus body

_zip_lock = threading.Lock()
CLIENT_FACTORY = open_client  # looked up at call time; tests replace it


class FormError(ValueError):
    """A request field is invalid; the message is safe to show."""


# --- helpers -----------------------------------------------------------------

def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _nessus_ok(session: Session, settings: Settings) -> bool:
    return resolve_conn(session, settings) is not None


def _get(session: Session, request_id: int) -> Req:
    req = session.get(Req, request_id)
    if req is None:
        raise HTTPException(status_code=404)
    return req


def _back(request_id: int) -> RedirectResponse:
    return RedirectResponse(f"/requests/{request_id}", status_code=303)


def _list_scans(conn: NessusConn) -> tuple[list, list | None]:
    """Scans and folders (``None`` when folders cannot be listed); runs in a worker thread."""
    with CLIENT_FACTORY(conn) as nc:
        scans = nc.list_scans()
        try:
            folders = nc.list_folders()
        except NessusError as e:
            log.warning("Nessus folders could not be listed: %s", e)
            folders = None
    return scans, folders


async def _scans(conn: NessusConn | None) -> tuple[list, list | None, str | None]:
    if conn is None:
        return [], None, None
    try:
        scans, folders = await asyncio.to_thread(_list_scans, conn)
    except NessusError as e:
        return [], None, f"Nessus scans could not be listed: {e}"
    return sorted(scans, key=lambda s: s.last_modified, reverse=True), folders, None


def _finished_runs(conn: NessusConn, scan_id: int) -> list:
    with CLIENT_FACTORY(conn) as nc:
        return [r for r in nc.scan_history(scan_id) if r.status == "completed"]


def run_import_pass(factory: sessionmaker, settings: Settings) -> None:
    """Background task: import linked scans Nessus already has, without waiting for the poller."""
    try:
        with factory() as session:
            conn = resolve_conn(session, settings)
            if conn is None:
                return
            with CLIENT_FACTORY(conn) as client:
                watch_once(session, settings, client)
    except Exception:  # noqa: BLE001 - the poller retries; never break the response
        log.exception("immediate Nessus import pass failed")


def _kick_import(factory: sessionmaker, settings: Settings) -> None:
    run_import_pass(factory, settings)  # module attribute looked up at call time


def _parents(session: Session) -> list[Req]:
    return list(session.scalars(
        select(Req).where(Req.status.in_(PARENT_STATUSES)).order_by(Req.created_at.desc())))


@dataclass
class Meta:
    ticket_no: str
    requester: str
    assessor: str
    report_date: date
    classification: str
    cover: str | None


def _validate_meta(ticket_no: str, requester: str, assessor: str, report_date: str,
                   classification: str, cover: str, fallback: str | None = None) -> Meta:
    ticket_no, requester, assessor = ticket_no.strip(), requester.strip(), assessor.strip()
    if not ticket_no:
        raise FormError("Enter a ticket or document number.")
    if not requester:
        raise FormError("Enter who requested the assessment.")
    if not assessor:
        raise FormError("Enter the assessor's name.")
    try:
        rd = date.fromisoformat(report_date.strip())
    except ValueError:
        raise FormError("Enter the report date as YYYY-MM-DD.") from None
    if cover and cover not in COVERS:
        raise FormError("Choose cover A, B or C, or the client default.")
    return Meta(ticket_no[:100], requester[:200], assessor[:200], rd,
                classification.strip()[:50] or fallback or "Confidential", cover or None)


def _check_extension(filename: str | None) -> str:
    name = Path(filename or "").name
    if not name.lower().endswith(ALLOWED_EXT):
        raise FormError("Choose a Nessus export (.nessus or .xml file).")
    return name[:500]


async def _sniff(upload: UploadFile) -> None:
    head = await upload.read(512)
    await upload.seek(0)
    head = head.removeprefix(b"\xef\xbb\xbf").lstrip()
    if not head.startswith((b"<?xml", b"<NessusClientData_v2")):
        raise FormError("This file is not a Nessus export. Export the scan as .nessus and try again.")


class UploadCancelled(Exception):
    """The request handling the upload was cancelled; the copy thread stops."""


def _copy(src: BinaryIO, dest: Path, cap: int, cancel: threading.Event | None = None) -> None:
    """Stream ``src`` to ``dest`` in 1 MB chunks (``.part`` first, then rename).

    ``cancel`` is checked per chunk: a cancelled ``await to_thread`` does not stop the thread,
    so the caller sets it to make the copy give up and remove the ``.part`` file.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    written = 0
    try:
        with part.open("wb") as out:
            while chunk := src.read(CHUNK):
                if cancel is not None and cancel.is_set():
                    raise UploadCancelled()
                written += len(chunk)
                if written > cap:
                    raise FormError("The file is larger than the upload limit.")
                out.write(chunk)
        part.replace(dest)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def _run_ingest(factory: sessionmaker, request_id: int, path: Path, settings: Settings) -> None:
    """Background task (thread pool): parse the upload without blocking the event loop."""
    with factory() as session:
        try:
            ingest_file(session, request_id, path, settings=settings)
        except Exception as e:  # noqa: BLE001 - ingest records its own failures; this is a backstop
            log.exception("import of request %s failed", request_id)
            session.rollback()
            session.execute(update(Req).where(Req.id == request_id).values(
                status="failed", error=f"Import failed: {type(e).__name__}"))
            session.commit()


async def _store_upload(request: Request, session: Session, req: Req, upload: UploadFile,
                        filename: str, tasks: BackgroundTasks) -> None:
    """Save the upload for ``req`` (already claimed as ``importing``) and queue the import."""
    settings = _settings(request)
    dest = Path(settings.data_dir) / "uploads" / f"{req.id}.nessus"
    cancel = threading.Event()
    try:
        await asyncio.to_thread(_copy, upload.file, dest, settings.max_upload_mb * CHUNK, cancel)
    except BaseException as e:
        cancel.set()  # stop the copy thread if it is still running; it removes the .part
        if isinstance(e, FormError):
            message = str(e)
        elif isinstance(e, Exception):
            message = "The upload could not be saved."
        else:
            message = "The upload was interrupted. Upload the file again."
        session.rollback()
        session.execute(update(Req).where(Req.id == req.id).values(status="failed", error=message))
        session.commit()
        if isinstance(e, Exception):
            return
        raise  # cancellation and other BaseExceptions keep propagating
    req.nessus_path = str(dest)
    req.source_filename = filename
    req.error = None
    session.commit()
    tasks.add_task(_run_ingest, request.app.state.session_factory, req.id, dest, settings)


def report_counts(session: Session, request_id: int) -> dict[str, int]:
    rows = session.execute(
        select(Report.status, func.count()).join(Host, Host.id == Report.host_id)
        .where(Host.request_id == request_id).group_by(Report.status)).all()
    counts = {"pending": 0, "running": 0, "done": 0, "failed": 0}
    for status, n in rows:
        counts[status] = n
    counts["total"] = sum(n for _, n in rows)
    return counts


def _output_file(settings: Settings, stored: str | None) -> Path | None:
    """The stored path, resolved, if it is an existing file under data_dir/output."""
    if not stored:
        return None
    try:
        root = (Path(settings.data_dir) / "output").resolve()
        p = Path(stored).resolve()
    except (OSError, RuntimeError):
        return None
    if not p.is_relative_to(root) or not p.is_file():
        return None
    return p


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._") or "request"


# --- dashboard ------------------------------------------------------------------

@router.get("/")
def dashboard(request: Request, _: User = Depends(require_user),
              session: Session = Depends(get_session)):
    host_counts = dict(session.execute(
        select(Host.request_id, func.count()).group_by(Host.request_id)).all())
    reqs = list(session.scalars(select(Req).order_by(Req.created_at.desc(), Req.id.desc())))
    return render(request, "dashboard.html", requests=reqs, host_counts=host_counts,
                  disk=disk_usage(_settings(request)), kinds=KINDS, labels=STATUS_LABELS)


# --- create / edit ---------------------------------------------------------------

async def _form_page(request: Request, session: Session, values: dict, status_code: int = 200,
                     error: str | None = None):
    settings = _settings(request)
    conn = resolve_conn(session, settings)
    scans, folders, scan_error = await _scans(conn)
    return render(request, "request_form.html", status_code, values=values, error=error,
                  clients=list(session.scalars(select(Client).order_by(Client.name))),
                  parents=_parents(session), covers=COVERS, nessus_ok=conn is not None,
                  scans=scans, folders=folders, scan_error=scan_error, max_upload_mb=settings.max_upload_mb)


@router.get("/nessus/scans/{scan_id}/history")
def scan_history(request: Request, scan_id: int, _: User = Depends(require_user),
                 session: Session = Depends(get_session)):
    conn = resolve_conn(session, _settings(request))
    if conn is None:
        return JSONResponse({"error": "Nessus is not connected."}, status_code=503)
    try:
        runs = _finished_runs(conn, scan_id)
    except NessusError as e:
        return JSONResponse({"error": f"Nessus runs could not be listed: {e}"}, status_code=502)
    return {"runs": [{"history_id": r.history_id, "status": r.status,
                      "finished": localtime(r.finished)} for r in runs]}


@router.get("/requests/new")
async def new_request(request: Request, client_id: int | None = None, parent_id: int | None = None,
                      _: User = Depends(require_user), session: Session = Depends(get_session)):
    values = {"kind": "retest" if parent_id else "new", "client_id": client_id,
              "parent_id": parent_id, "ticket_no": "", "requester": "", "assessor": "",
              "report_date": date.today().isoformat(),
              "classification": "Confidential" if parent_id else "",
              "cover": "", "source": "upload", "nessus_scan_id": None,
              "nessus_history_id": None}
    if parent_id:
        parent = session.get(Req, parent_id)
        if parent is not None:
            values["client_id"] = parent.client_id
    chosen = session.get(Client, values["client_id"]) if values["client_id"] else None
    if parent_id and chosen is not None and chosen.default_classification:
        values["classification"] = chosen.default_classification
    return await _form_page(request, session, values)


@router.post("/requests")
async def create_request(
    request: Request, tasks: BackgroundTasks,
    kind: str = Form("new"), client_id: str = Form(""), parent_id: str = Form(""),
    ticket_no: str = Form(""), requester: str = Form(""), assessor: str = Form(""),
    report_date: str = Form(""), classification: str = Form(""), cover: str = Form(""),
    source: str = Form("upload"), nessus_scan_id: str = Form(""),
    nessus_history_id: str = Form(""),
    nessus_file: UploadFile | None = File(None),
    _: User = Depends(require_user), session: Session = Depends(get_session),
):
    settings = _settings(request)
    values = {"kind": kind, "client_id": _int(client_id), "parent_id": _int(parent_id),
              "ticket_no": ticket_no, "requester": requester, "assessor": assessor,
              "report_date": report_date, "classification": classification, "cover": cover,
              "source": source, "nessus_scan_id": _int(nessus_scan_id),
              "nessus_history_id": _int(nessus_history_id)}
    try:
        if kind not in KINDS:
            raise FormError("Choose new assessment or retest.")
        client = session.get(Client, values["client_id"]) if values["client_id"] else None
        if client is None:
            raise FormError("Choose a client.")
        parent = None
        if kind == "retest":
            parent = session.get(Req, values["parent_id"]) if values["parent_id"] else None
            if parent is None:
                raise FormError("Choose the original request this retest follows.")
            if parent.client_id != client.id:
                raise FormError("The original request must belong to the same client.")
            if parent.status not in PARENT_STATUSES:
                raise FormError("The original request has no imported scan yet.")
        meta = _validate_meta(ticket_no, requester, assessor, report_date, classification, cover,
                              client.default_classification)
        filename = None
        if source == "upload":
            if nessus_file is None or not nessus_file.filename:
                raise FormError("Choose the .nessus file to upload.")
            filename = _check_extension(nessus_file.filename)
            await _sniff(nessus_file)
        elif source == "scan":
            if not _nessus_ok(session, settings):
                raise FormError("Nessus is not connected. Upload the .nessus file instead.")
            if values["nessus_scan_id"] is None:
                raise FormError("Choose a Nessus scan.")
            if values["nessus_history_id"] is not None:
                conn = resolve_conn(session, settings)
                try:
                    runs = await asyncio.to_thread(
                        _finished_runs, conn, values["nessus_scan_id"])
                except NessusError as e:
                    raise FormError(f"Nessus scans could not be listed: {e}") from None
                if values["nessus_history_id"] not in {r.history_id for r in runs}:
                    raise FormError("Choose a finished run of this scan, or Latest.")
        else:
            raise FormError("Choose where the scan comes from.")
    except FormError as e:
        return await _form_page(request, session, values, 400, str(e))

    req = Req(client_id=client.id, kind=kind, parent_id=parent.id if parent else None,
              ticket_no=meta.ticket_no, requester=meta.requester, assessor=meta.assessor,
              report_date=meta.report_date, classification=meta.classification, cover=meta.cover,
              status="importing" if source == "upload" else "waiting_scan",
              nessus_scan_id=values["nessus_scan_id"] if source == "scan" else None,
              nessus_history_id=values["nessus_history_id"] if source == "scan" else None)
    session.add(req)
    session.commit()
    if source == "upload":
        await _store_upload(request, session, req, nessus_file, filename, tasks)
        flash(request, "Request created. The scan is being imported.")
    else:
        tasks.add_task(_kick_import, request.app.state.session_factory, settings)
        flash(request, "Request created. A finished scan is imported now; a running scan is "
                       "imported when Nessus marks it completed.")
    return _back(req.id)


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


@router.post("/requests/{request_id}/upload")
async def upload_scan(request: Request, request_id: int, tasks: BackgroundTasks,
                      nessus_file: UploadFile | None = File(None),
                      _: User = Depends(require_user), session: Session = Depends(get_session)):
    req = _get(session, request_id)
    try:
        if nessus_file is None or not nessus_file.filename:
            raise FormError("Choose the .nessus file to upload.")
        filename = _check_extension(nessus_file.filename)
        await _sniff(nessus_file)
    except FormError as e:
        flash(request, str(e))
        return _back(req.id)
    claimed = session.execute(update(Req).where(
        Req.id == req.id, Req.status.in_(UPLOAD_STATUSES)).values(
        status="importing", nessus_scan_id=None, error=None)).rowcount
    session.commit()
    if not claimed:
        flash(request, "A scan can only be uploaded while the request has no imported scan.")
        return _back(req.id)
    session.refresh(req)
    await _store_upload(request, session, req, nessus_file, filename, tasks)
    flash(request, "The scan is being imported.")
    return _back(req.id)


@router.get("/requests/{request_id}/edit")
def edit_request(request: Request, request_id: int, _: User = Depends(require_user),
                 session: Session = Depends(get_session)):
    req = _get(session, request_id)
    values = {"ticket_no": req.ticket_no, "requester": req.requester, "assessor": req.assessor,
              "report_date": req.report_date.isoformat(), "classification": req.classification,
              "cover": req.cover or ""}
    return render(request, "request_form.html", req=req, values=values, covers=COVERS,
                  kinds=KINDS)


@router.post("/requests/{request_id}")
def update_request(request: Request, request_id: int, ticket_no: str = Form(""),
                   requester: str = Form(""), assessor: str = Form(""),
                   report_date: str = Form(""), classification: str = Form(""),
                   cover: str = Form(""), _: User = Depends(require_user),
                   session: Session = Depends(get_session)):
    req = _get(session, request_id)
    values = {"ticket_no": ticket_no, "requester": requester, "assessor": assessor,
              "report_date": report_date, "classification": classification, "cover": cover}
    try:
        meta = _validate_meta(ticket_no, requester, assessor, report_date, classification, cover)
    except FormError as e:
        return render(request, "request_form.html", 400, req=req, values=values, covers=COVERS,
                      kinds=KINDS, error=str(e))
    for k, v in vars(meta).items():
        setattr(req, k, v)
    session.commit()
    flash(request, "Request details saved. Generate the reports again to apply them to the PDFs.")
    return _back(req.id)


# --- detail / host review -----------------------------------------------------------

def _detail(request: Request, session: Session, req: Req, status_code: int = 200, **ctx):
    hosts = list(session.scalars(select(Host).where(Host.request_id == req.id).order_by(Host.id)))
    q = request.query_params.get("q", "").strip()
    min_sev = _int(request.query_params.get("min_sev"))
    min_sev = min_sev if min_sev in (3, 4) else None
    valid = request.query_params.get("valid")
    valid = valid if valid in ("ok", "failed") else None
    visible = filter_hosts(hosts, q, min_sev, valid)
    reports = {r.host_id: r for r in session.scalars(
        select(Report).join(Host, Host.id == Report.host_id).where(Host.request_id == req.id))}
    return render(
        request, "request_detail.html", status_code, req=req, hosts=hosts, visible=visible,
        reports=reports, selected_count=sum(1 for h in hosts if h.selected),
        flt={"q": q, "min_sev": min_sev, "valid": valid, "active": bool(q or min_sev or valid)},
        counts=report_counts(session, req.id), retests=_retests(session, req.id),
        parent=session.get(Req, req.parent_id) if req.parent_id else None,
        missing=missing_in_retest(session, req.id), kinds=KINDS, labels=STATUS_LABELS,
        can_upload=req.status in UPLOAD_STATUSES, can_generate=req.status in GENERATE_STATUSES,
        polling=req.status in POLL_STATUSES, unnamed=sum(1 for h in hosts if not h.server_name),
        **ctx)


@router.get("/requests/{request_id}")
def request_detail(request: Request, request_id: int, _: User = Depends(require_user),
                   session: Session = Depends(get_session)):
    return _detail(request, session, _get(session, request_id))


@router.get("/requests/{request_id}/status")
def request_status(request_id: int, _: User = Depends(require_user),
                   session: Session = Depends(get_session)):
    req = _get(session, request_id)
    return {"status": req.status, "label": STATUS_LABELS.get(req.status, req.status),
            "error": req.error, "busy": req.status in POLL_STATUSES,
            **report_counts(session, req.id)}


_HOSTS_FORM = re.compile(r"/requests/(\d+)/hosts")


def form_max_fields(request: Request) -> int:
    """Field cap for form parsing: the host table grows with the scan (``app.state`` hook)."""
    m = _HOSTS_FORM.fullmatch(request.url.path)
    if m is None or request.method != "POST":
        return DEFAULT_MAX_FIELDS
    with request.app.state.session_factory() as session:
        n = session.scalar(select(func.count()).select_from(Host).where(
            Host.request_id == int(m.group(1)))) or 0
    return n * 4 + 100  # host_id, server_name, selected per host, plus buttons and token


@router.post("/requests/{request_id}/hosts")
async def save_hosts(request: Request, request_id: int, _: User = Depends(require_user),
                     session: Session = Depends(get_session)):
    # No Form(...) parameters on purpose: FastAPI would parse the body itself with
    # Starlette's 1000-field default. csrf_protect parses it with form_max_fields instead,
    # and this call returns that cached form.
    form = await request.form(max_fields=form_max_fields(request))
    host_id, server_name = form.getlist("host_id"), form.getlist("server_name")
    selected = form.getlist("selected")
    action, regenerate = form.get("action", "save"), form.get("regenerate", "")
    req = _get(session, request_id)
    ids = [_int(x) if isinstance(x, str) else None for x in host_id]
    if (len(ids) != len(server_name) or None in ids
            or not all(isinstance(x, str) for x in [*server_name, *selected, action, regenerate])):
        return _detail(request, session, req, 400,
                       error="The host table could not be read. Reload the page and try again.")
    hosts = {h.id: h for h in session.scalars(
        select(Host).where(Host.request_id == req.id, Host.id.in_(ids)))}
    chosen = {_int(x) for x in selected}
    typed: dict[str, str] = {}
    for hid, name in zip(ids, server_name, strict=True):
        host = hosts.get(hid)
        if host is None:
            continue
        host.selected = hid in chosen
        name = name.strip()[:200]
        if name == (host.server_name or ""):
            continue  # unchanged (incl. FQDN fallbacks): leave the inventory alone
        host.server_name = name or None  # a blank cell clears this host only
        if name:
            typed[host.ip] = name
    set_client_names(session, req.client_id, typed)  # only names the user typed
    session.commit()

    target = _int(regenerate)
    if target is None and action != "generate":
        flash(request, "Server names saved.")
        return _back(req.id)
    if req.status not in GENERATE_STATUSES:
        flash(request, "Import the scan before generating reports.")
        return _back(req.id)
    if target is not None:
        if target not in hosts:
            raise HTTPException(status_code=404)
        n = enqueue_request(session, req.id, [target])
        flash(request, "The report for this host is being generated again." if n else
              "This host was not regenerated. Select it and make sure it passed validation.")
    elif req.status == "generating":
        flash(request, "Reports are already being generated. Wait until they finish, "
                       "or regenerate single hosts.")
        return _back(req.id)
    else:
        n = enqueue_request(session, req.id)
        flash(request, f"Generating {n} report{'s' if n != 1 else ''}." if n else
              "No hosts to generate. Select at least one host that passed validation.")
    return _back(req.id)


@router.post("/requests/{request_id}/hosts/select-ips")
def select_by_ips(request: Request, request_id: int, ips: str = Form(""),
                  _: User = Depends(require_user), session: Session = Depends(get_session)):
    req = _get(session, request_id)
    hosts = list(session.scalars(select(Host).where(Host.request_id == req.id)))
    nets, bad = parse_ip_spec(ips)
    if not nets:
        flash(request, "Enter at least one IP, range or CIDR.")
        if bad:
            flash(request, "These lines matched no host or could not be read: " + ", ".join(bad))
        return _back(req.id)
    chosen = match_hosts(hosts, nets)
    for h in hosts:
        h.selected = h.id in chosen
    session.commit()
    unmatched = list(bad)
    for raw in ips.splitlines():  # lines that parsed but matched no host
        line = raw.strip()
        if not line or line in unmatched:
            continue
        line_nets, _bad = parse_ip_spec(line)
        if not match_hosts(hosts, line_nets):
            unmatched.append(line)
    n = len(chosen)
    flash(request, f"Selected {n} hosts.")
    if unmatched:
        order = {line.strip(): i for i, line in reversed(list(enumerate(ips.splitlines())))}
        unmatched.sort(key=lambda x: order.get(x, 0))
        flash(request, "These lines matched no host or could not be read: " + ", ".join(unmatched))
    return _back(req.id)


@router.post("/requests/{request_id}/names")
def paste_names(request: Request, request_id: int, bulk: str = Form(""),
                _: User = Depends(require_user), session: Session = Depends(get_session)):
    req = _get(session, request_id)
    names = parse_bulk_names(bulk)
    ips = set(session.scalars(select(Host.ip).where(Host.request_id == req.id)))
    upsert_names(session, req.id, names)
    session.commit()
    matched = sum(1 for ip in names if ip in ips)
    flash(request, f"{len(names)} server name{'s' if len(names) != 1 else ''} saved "
                   f"({matched} in this request). Other IP addresses were added to the host inventory.")
    return _back(req.id)


# --- downloads ----------------------------------------------------------------------

@router.get("/reports/{report_id}/download")
def download_report(request: Request, report_id: int, _: User = Depends(require_user),
                    session: Session = Depends(get_session)):
    rep = session.get(Report, report_id)
    p = _output_file(_settings(request), rep.pdf_path if rep and rep.status == "done" else None)
    if p is None:
        raise HTTPException(status_code=404)
    return FileResponse(p, media_type="application/pdf", filename=p.name)


def _zip_fresh(session: Session, settings: Settings, req: Req) -> Path | None:
    current = _output_file(settings, req.zip_path)
    newest = session.scalar(
        select(func.max(Report.finished_at)).join(Host, Host.id == Report.host_id)
        .where(Host.request_id == req.id, Report.status == "done"))
    if current is not None and (newest is None or current.stat().st_mtime >= newest.timestamp()):
        return current
    return None


@router.get("/requests/{request_id}/zip")
def download_zip(request: Request, request_id: int, _: User = Depends(require_user),
                 session: Session = Depends(get_session)):
    settings = _settings(request)
    req = _get(session, request_id)
    if req.status != "generated" or not report_counts(session, req.id)["done"]:
        raise HTTPException(status_code=404)
    with _zip_lock:
        p = _zip_fresh(session, settings, req)
        if p is None:
            zip_request(session, req.id, settings)
            p = _output_file(settings, req.zip_path)
    if p is None:
        raise HTTPException(status_code=404)
    client = session.get(Client, req.client_id)
    return FileResponse(p, media_type="application/zip",
                        filename=f"{_safe_name(client.name)}_{_safe_name(req.ticket_no)}.zip")


# --- delete -------------------------------------------------------------------------

@router.get("/requests/{request_id}/delete-files")
def confirm_delete_files(request: Request, request_id: int, _: User = Depends(require_user),
                         session: Session = Depends(get_session)):
    req = _get(session, request_id)
    return render(request, "request_delete_files.html", req=req)


@router.post("/requests/{request_id}/delete-files")
def do_delete_files(request: Request, request_id: int, _: User = Depends(require_user),
                    session: Session = Depends(get_session)):
    req = _get(session, request_id)
    try:
        freed = delete_request_files(session, _settings(request), req.id)
    except RequestBusyError:
        session.rollback()
        return render(request, "request_delete_files.html", 409, req=req, error=BUSY_MESSAGE)
    flash(request, f"Local files deleted ({freed / CHUNK:.1f} MB freed). The request is archived.")
    return _back(req.id)


def _retests(session: Session, request_id: int) -> list[Req]:
    return list(session.scalars(select(Req).where(Req.parent_id == request_id).order_by(Req.id)))


@router.get("/requests/{request_id}/delete")
def confirm_delete(request: Request, request_id: int, _: User = Depends(require_user),
                   session: Session = Depends(get_session)):
    req = _get(session, request_id)
    return render(request, "request_delete.html", req=req, retests=_retests(session, req.id),
                  kinds=KINDS)


@router.post("/requests/{request_id}/delete")
def do_delete(request: Request, request_id: int, force: bool = Form(False),
              _: User = Depends(require_user), session: Session = Depends(get_session)):
    req = _get(session, request_id)
    retests = _retests(session, req.id)

    def again(code: int, error: str):
        return render(request, "request_delete.html", code, req=req, retests=retests,
                      kinds=KINDS, error=error)

    # `force` only confirms deleting retests; never delete while a worker or import is busy.
    if req.status in BUSY or any(r.status in BUSY for r in retests):
        return again(409, BUSY_MESSAGE)
    try:
        delete_request(session, _settings(request), req.id, force=force)
    except HasRetestsError:
        session.rollback()
        return again(400, "Tick the box to confirm that the retests will be deleted too.")
    except RequestBusyError:
        session.rollback()
        return again(409, BUSY_MESSAGE)
    flash(request, f"Request {req.ticket_no} deleted.")
    return RedirectResponse("/", status_code=303)
