"""Local storage management: disk usage, file cleanup, deletion, janitor.

Every deletion resolves the path and requires it to live under ``settings.data_dir``;
DB-supplied paths outside it are logged and skipped. ``data_dir/assets`` is only
touched by ``delete_client`` (that client's own logo/cover files).
"""
from __future__ import annotations

import logging
import os
import shutil
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, selectinload

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, InventoryEntry, Report, Request

log = logging.getLogger(__name__)


class HasRetestsError(Exception):
    """The request still has retest requests referencing it."""


class RequestBusyError(Exception):
    """The request is importing or generating; its files must not be touched."""


_BUSY = ("generating", "importing")


class ClientHasRequestsError(Exception):
    """The client still has requests."""


@dataclass
class DiskUsage:
    total: int
    used: int
    free: int
    data_dir_bytes: int


def _safe(settings: Settings, p: str | Path | None) -> Path | None:
    """Resolved path if it lies strictly inside data_dir, else None (logged)."""
    if not p:
        return None
    try:
        root = Path(settings.data_dir).resolve()
        rp = Path(p).resolve()
    except (OSError, RuntimeError):
        log.warning("cannot resolve path %r; skipping", p)
        return None
    if rp == root or not rp.is_relative_to(root):
        log.warning("refusing path outside data_dir: %s", p)
        return None
    return rp


def _size(p: Path) -> int:
    """Total bytes under p; vanished/unreadable files are skipped, symlinks not followed."""
    total = 0

    def one(path) -> int:
        try:
            st = os.lstat(path)
        except OSError:
            return 0
        return st.st_size if not os.path.isdir(path) or os.path.islink(path) else 0

    if p.is_dir() and not p.is_symlink():
        for dirpath, _dirs, files in os.walk(p, followlinks=False):
            for name in files:
                total += one(os.path.join(dirpath, name))
        return total
    return one(p)


def _remove(p: Path) -> None:
    try:
        if p.is_symlink():
            p.unlink(missing_ok=True)
        elif p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)
    except OSError:
        log.warning("failed to remove %s", p, exc_info=True)


_DU_LOCK = threading.Lock()
_DU_CACHE: dict[str, tuple[float, DiskUsage]] = {}
DISK_USAGE_TTL = 60.0


def invalidate_disk_usage_cache(data_dir: Path | None = None) -> None:
    with _DU_LOCK:
        if data_dir is None:
            _DU_CACHE.clear()
        else:
            _DU_CACHE.pop(str(Path(data_dir)), None)


def disk_usage(settings: Settings, use_cache: bool = False) -> DiskUsage:
    d = Path(settings.data_dir)
    key = str(d)
    if use_cache:
        now = time.monotonic()
        with _DU_LOCK:
            hit = _DU_CACHE.get(key)
            if hit is not None and (now - hit[0]) < DISK_USAGE_TTL:
                return hit[1]
    probe = d
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    du = shutil.disk_usage(probe)
    res = DiskUsage(du.total, du.used, du.free, _size(d) if d.exists() else 0)
    if use_cache:
        with _DU_LOCK:
            _DU_CACHE[key] = (time.monotonic(), res)
    return res


def _request_paths(
    session: Session,
    settings: Settings,
    req: Request,
    pdfs: list[str] | None = None,
) -> list[Path]:
    """Unique safe local file/dir paths belonging to a request."""
    def safe(p):
        rp = _safe(settings, p)
        if rp is None:
            return None
        root = Path(settings.data_dir).resolve()
        if not any(rp.is_relative_to(root / sub) and rp != root / sub for sub in ("output", "uploads")):
            log.warning("refusing request path outside output/uploads: %s", p)
            return None
        return rp

    cands: list[Path | None] = [
        safe(Path(settings.data_dir) / "output" / str(req.id)),
        safe(Path(settings.data_dir) / "output" / f"{req.id}.zip"),
        safe(req.zip_path),
        safe(req.rollup_pdf_path),
        safe(req.nessus_path),
    ]
    if pdfs is None:
        pdfs = list(session.scalars(
            select(Report.pdf_path).join(Host, Report.host_id == Host.id)
            .where(Host.request_id == req.id, Report.pdf_path.is_not(None))
        ))
    for pdf in pdfs:
        cands.append(safe(pdf))
    out: list[Path] = []
    for p in cands:
        if p is not None and p not in out and p.exists():
            out.append(p)
    # drop paths nested in another listed path (avoid double counting)
    return [p for p in out if not any(q != p and p.is_relative_to(q) for q in out)]


def request_file_sizes(session: Session, settings: Settings) -> list[tuple[Request, int]]:
    reqs = list(session.scalars(select(Request).options(selectinload(Request.client))))
    by_req: dict[int, list[str]] = {}
    for rid, pdf in session.execute(
        select(Host.request_id, Report.pdf_path)
        .join(Report, Report.host_id == Host.id)
        .where(Report.pdf_path.is_not(None))
    ):
        by_req.setdefault(rid, []).append(pdf)
    res = []
    for req in reqs:
        n = sum(_size(p) for p in _request_paths(session, settings, req, by_req.get(req.id, [])))
        if n > 0:
            res.append((req, n))
    res.sort(key=lambda t: t[1], reverse=True)
    return res


def delete_request_files(session: Session, settings: Settings, request_id: int) -> int:
    """Remove a request's local files; keep DB rows and Host.data_gz. Returns bytes freed."""
    req = session.get(Request, request_id)
    if req is None:
        raise LookupError(f"request {request_id} not found")
    if req.status in _BUSY:
        raise RequestBusyError(f"request {request_id} is {req.status}")
    paths = _request_paths(session, settings, req)
    claimed = session.execute(
        update(Request)
        .where(Request.id == request_id, Request.status.notin_(_BUSY))
        .values(zip_path=None, rollup_pdf_path=None, nessus_path=None, status="archived")
    ).rowcount
    if not claimed:
        session.rollback()
        refreshed = session.get(Request, request_id, populate_existing=True)
        if refreshed is None:
            raise LookupError(f"request {request_id} not found")
        raise RequestBusyError(f"request {request_id} is {refreshed.status}")
    host_ids = select(Host.id).where(Host.request_id == request_id)
    session.execute(
        update(Report)
        .where(Report.host_id.in_(host_ids), Report.status == "done")
        .values(status="archived", pdf_path=None)
    )
    session.execute(
        update(Report)
        .where(Report.host_id.in_(host_ids), Report.status != "running")
        .values(pdf_path=None)
    )
    session.commit()
    freed = 0
    for p in paths:
        freed += _size(p)
        _remove(p)
    invalidate_disk_usage_cache(settings.data_dir)
    return freed


def _children(session: Session, request_id: int) -> list[Request]:
    return list(session.scalars(select(Request).where(Request.parent_id == request_id)))


def _has_busy_descendant(session: Session, request_id: int) -> str | None:
    for kid in _children(session, request_id):
        if kid.status in _BUSY:
            return kid.status
        nested = _has_busy_descendant(session, kid.id)
        if nested is not None:
            return nested
    return None


def _collect_request_tree_paths(session: Session, settings: Settings, request_id: int) -> list[Path]:
    req = session.get(Request, request_id)
    if req is None:
        return []
    paths = _request_paths(session, settings, req)
    for kid in _children(session, request_id):
        paths.extend(_collect_request_tree_paths(session, settings, kid.id))
    return paths


def _delete_request_rows(session: Session, request_id: int) -> None:
    req = session.get(Request, request_id)
    if req is None:
        return
    for kid in _children(session, request_id):
        _delete_request_rows(session, kid.id)
    session.delete(req)
    session.flush()


def delete_request(
    session: Session,
    settings: Settings,
    request_id: int,
    force: bool = False,
    *,
    allow_busy: bool | None = None,
) -> None:
    """Delete a request's files and rows. Retest children block it unless ``force``."""
    req = session.get(Request, request_id)
    if req is None:
        raise LookupError(f"request {request_id} not found")
    permit_busy = force if allow_busy is None else allow_busy
    if not permit_busy and req.status in _BUSY:
        raise RequestBusyError(f"request {request_id} is {req.status}")
    kids = _children(session, request_id)
    if kids and not force:
        raise HasRetestsError(f"request {request_id} has {len(kids)} retest(s)")
    if not permit_busy:
        busy_kid = _has_busy_descendant(session, request_id)
        if busy_kid is not None:
            raise RequestBusyError(f"retest of request {request_id} is {busy_kid}")
    paths = _collect_request_tree_paths(session, settings, request_id)
    _delete_request_rows(session, request_id)
    session.commit()
    for p in dict.fromkeys(paths):  # files go only after the DB delete succeeded
        _remove(p)
    invalidate_disk_usage_cache(settings.data_dir)


def delete_client(
    session: Session,
    settings: Settings,
    client_id: int,
    force: bool = False,
    *,
    allow_busy: bool = False,
) -> None:
    client = session.get(Client, client_id)
    if client is None:
        raise LookupError(f"client {client_id} not found")
    reqs = list(session.scalars(select(Request).where(Request.client_id == client_id)))
    if reqs and not force:
        raise ClientHasRequestsError(f"client {client_id} has {len(reqs)} request(s)")
    if not allow_busy:
        for req in reqs:
            if req.status in _BUSY or _has_busy_descendant(session, req.id) is not None:
                raise RequestBusyError(f"client {client_id} has busy requests")
    tree_paths: list[Path] = []
    for req in reqs:
        if session.get(Request, req.id) is not None:
            tree_paths.extend(_collect_request_tree_paths(session, settings, req.id))
    for req in reqs:
        if session.get(Request, req.id) is not None:
            _delete_request_rows(session, req.id)

    assets = Path(settings.data_dir) / "assets"
    asset_paths: list[Path] = []
    for rel in (client.logo_path, client.cover_image_path):
        if not rel:
            continue
        p = Path(rel)
        p = _safe(settings, p if p.is_absolute() else assets / p)
        if p is None or not p.is_file():
            continue
        shared = session.scalar(
            select(Client.id).where(
                Client.id != client_id,
                (Client.logo_path == rel) | (Client.cover_image_path == rel),
            ).limit(1)
        )
        if shared is None:
            asset_paths.append(p)
    for e in session.scalars(select(InventoryEntry).where(InventoryEntry.client_id == client_id)):
        session.delete(e)
    session.delete(client)
    session.commit()
    for p in dict.fromkeys([*tree_paths, *asset_paths]):
        _remove(p)
    invalidate_disk_usage_cache(settings.data_dir)


def remove_orphaned_parts(settings: Settings) -> int:
    """Delete ``uploads/*.part`` and orphaned ``output/*.tmp`` files left by a crash.

    Only called on startup, before any upload or render can be in progress.
    """
    n = 0
    uploads = Path(settings.data_dir) / "uploads"
    if uploads.is_dir():
        for entry in uploads.glob("*.part"):
            try:
                if entry.is_file() or entry.is_symlink():
                    entry.unlink()
                    n += 1
            except OSError:
                log.warning("could not remove orphaned upload %s", entry, exc_info=True)
    output = Path(settings.data_dir) / "output"
    if output.is_dir():
        for pattern in ("*.zip.tmp", "*/*.tmp"):
            for entry in output.glob(pattern):
                try:
                    if entry.is_file() or entry.is_symlink():
                        entry.unlink()
                        n += 1
                except OSError:
                    log.warning("could not remove orphaned temp output %s", entry, exc_info=True)
    return n


def janitor(session: Session, settings: Settings, now: datetime) -> None:
    """Purge stale tmp entries; archive old generated requests when retention is on."""
    cutoff = now.timestamp() - settings.tmp_ttl_days * 86400
    tmp = Path(settings.data_dir) / "tmp"
    if tmp.is_dir():
        for entry in tmp.iterdir():
            p = _safe(settings, entry)
            if p is None:
                continue
            try:
                if entry.lstat().st_mtime < cutoff:
                    _remove(entry if entry.is_symlink() else p)
            except OSError:
                log.warning("janitor failed on %s", entry, exc_info=True)
    if settings.retention_days > 0:
        rcut = now.timestamp() - settings.retention_days * 86400
        latest_done = dict(session.execute(
            select(Host.request_id, func.max(Report.finished_at))
            .join(Report, Report.host_id == Host.id)
            .where(Report.status == "done", Report.finished_at.is_not(None))
            .group_by(Host.request_id)
        ).all())
        for req in session.scalars(select(Request).where(Request.status == "generated")):
            z = _safe(settings, req.zip_path)
            try:
                if z is not None and z.is_file():
                    age_ts = z.stat().st_mtime
                else:
                    fin = latest_done.get(req.id) or req.created_at
                    if fin is None:
                        continue
                    if fin.tzinfo is None:
                        fin = fin.replace(tzinfo=timezone.utc)
                    age_ts = fin.timestamp()
                if age_ts < rcut:
                    delete_request_files(session, settings, req.id)
            except (OSError, RequestBusyError, OperationalError):
                session.rollback()
                log.warning("janitor failed on request %s", req.id, exc_info=True)
    try:
        session.commit()
        session.execute(text("PRAGMA incremental_vacuum(500)"))
        session.execute(text("PRAGMA wal_checkpoint(PASSIVE)"))
    except Exception:  # noqa: BLE001 - maintenance best-effort
        session.rollback()
    invalidate_disk_usage_cache(settings.data_dir)
