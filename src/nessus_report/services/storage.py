"""Local storage management: disk usage, file cleanup, deletion, janitor.

Every deletion resolves the path and requires it to live under ``settings.data_dir``;
DB-supplied paths outside it are logged and skipped. ``data_dir/assets`` is only
touched by ``delete_client`` (that client's own logo/cover files).
"""
from __future__ import annotations

import logging
import os
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from nessus_report.config import Settings
from nessus_report.db.models import Client, InventoryEntry, Report, Host, Request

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
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)
    except OSError:
        log.warning("failed to remove %s", p, exc_info=True)


def disk_usage(settings: Settings) -> DiskUsage:
    d = Path(settings.data_dir)
    probe = d
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    du = shutil.disk_usage(probe)
    return DiskUsage(du.total, du.used, du.free, _size(d) if d.exists() else 0)


def _request_paths(session: Session, settings: Settings, req: Request) -> list[Path]:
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
        safe(req.nessus_path),
    ]
    for (pdf,) in session.execute(
        select(Report.pdf_path).join(Host, Report.host_id == Host.id)
        .where(Host.request_id == req.id, Report.pdf_path.is_not(None))
    ):
        cands.append(safe(pdf))
    out: list[Path] = []
    for p in cands:
        if p is not None and p not in out and p.exists():
            out.append(p)
    # drop paths nested in another listed path (avoid double counting)
    return [p for p in out if not any(q != p and p.is_relative_to(q) for q in out)]


def request_file_sizes(session: Session, settings: Settings) -> list[tuple[Request, int]]:
    res = []
    for req in session.scalars(select(Request)):
        n = sum(_size(p) for p in _request_paths(session, settings, req))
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
    freed = 0
    for p in _request_paths(session, settings, req):
        freed += _size(p)
        _remove(p)
    req.zip_path = None
    req.nessus_path = None
    for rp in session.scalars(
        select(Report).join(Host, Report.host_id == Host.id).where(Host.request_id == request_id)
    ):
        rp.pdf_path = None
    req.status = "archived"
    session.commit()
    return freed


def _children(session: Session, request_id: int) -> list[Request]:
    return list(session.scalars(select(Request).where(Request.parent_id == request_id)))


def delete_request(session: Session, settings: Settings, request_id: int, force: bool = False) -> None:
    """Delete a request's files and rows. Retest children block it unless ``force``."""
    req = session.get(Request, request_id)
    if req is None:
        raise LookupError(f"request {request_id} not found")
    if req.status in _BUSY and not force:
        raise RequestBusyError(f"request {request_id} is {req.status}")
    kids = _children(session, request_id)
    if kids and not force:
        raise HasRetestsError(f"request {request_id} has {len(kids)} retest(s)")
    for kid in kids:
        delete_request(session, settings, kid.id, force=True)
    paths = _request_paths(session, settings, req)
    session.delete(req)
    session.commit()
    for p in paths:  # files go only after the DB delete succeeded
        _remove(p)


def delete_client(session: Session, settings: Settings, client_id: int, force: bool = False) -> None:
    client = session.get(Client, client_id)
    if client is None:
        raise LookupError(f"client {client_id} not found")
    ids = list(session.scalars(select(Request.id).where(Request.client_id == client_id)))
    if ids and not force:
        raise ClientHasRequestsError(f"client {client_id} has {len(ids)} request(s)")
    for rid in ids:
        if session.get(Request, rid) is not None:  # may already be gone as a child
            delete_request(session, settings, rid, force=True)
    assets = Path(settings.data_dir) / "assets"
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
            _remove(p)
    for e in session.scalars(select(InventoryEntry).where(InventoryEntry.client_id == client_id)):
        session.delete(e)
    session.delete(client)
    session.commit()


def remove_orphaned_parts(settings: Settings) -> int:
    """Delete ``uploads/*.part`` left by an upload or Nessus export cut short by a crash.

    Only called on startup, before any upload can be in progress.
    """
    uploads = Path(settings.data_dir) / "uploads"
    n = 0
    if not uploads.is_dir():
        return 0
    for entry in uploads.glob("*.part"):
        try:
            if entry.is_file() or entry.is_symlink():
                entry.unlink()
                n += 1
        except OSError:
            log.warning("could not remove orphaned upload %s", entry, exc_info=True)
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
        for req in session.scalars(select(Request).where(Request.status == "generated")):
            z = _safe(settings, req.zip_path)
            try:
                if z is not None and z.is_file() and z.stat().st_mtime < rcut:
                    delete_request_files(session, settings, req.id)
            except OSError:
                log.warning("janitor failed on request %s", req.id, exc_info=True)
