from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from nessus_report.config import Settings, get_settings
from nessus_report.db.models import Host, InventoryEntry, Request, compress_host
from nessus_report.engine.analytics import build_summary
from nessus_report.engine.parser import NessusParseError, iter_hosts
from nessus_report.engine.validate import reconcile
from nessus_report.services.host_select import severity_counts
from nessus_report.services.inventory import _norm
from nessus_report.services.storage import invalidate_disk_usage_cache

log = logging.getLogger(__name__)


@dataclass
class IngestResult:
    hosts: int = 0
    failed: list[str] = field(default_factory=list)


INTERRUPTED_IMPORT = "Import was interrupted; please upload the file again."


def recover_interrupted_imports(session: Session) -> int:
    """Startup recovery for requests a crash left in ``importing``.

    Linked-scan requests go back to ``waiting_scan`` so the watcher retries them; uploads
    cannot be retried (the file may be partial), so they fail with a clear message.
    """
    n = session.execute(update(Request).where(
        Request.status == "importing", Request.nessus_scan_id.is_not(None)
    ).values(status="waiting_scan", error=None)).rowcount
    n += session.execute(update(Request).where(Request.status == "importing").values(
        status="failed", error=INTERRUPTED_IMPORT)).rowcount
    session.commit()
    return n


def _fail(session: Session, request_id: int, message: str) -> None:
    session.rollback()
    request = session.get(Request, request_id)
    request.status = "failed"
    request.error = message
    session.commit()


@dataclass
class _StagedHost:
    """What phase 1 keeps per host: the compressed blob plus small metadata."""
    name: str
    ip: str
    fqdn: str | None
    os: str | None
    validation_ok: bool
    validation_errors: list[str]
    data_gz: bytes
    sev_counts: dict[str, int]


IMPORT_FAILED = "Import failed. See server logs for details."


def _parse(path: Path, result: IngestResult) -> tuple[list[_StagedHost], datetime | None]:
    """Phase 1: parse, summarise, reconcile and compress every host. Touches no database."""
    staged: list[_StagedHost] = []
    earliest = None
    for hd in iter_hosts(path):
        ref = hd.scan_start.date() if hd.scan_start else date.today()
        validation = reconcile(hd, build_summary(hd, ref))
        staged.append(_StagedHost(
            name=hd.name, ip=hd.ip, fqdn=hd.fqdn, os=hd.os, validation_ok=validation.ok,
            validation_errors=list(validation.errors), data_gz=compress_host(hd),
            sev_counts=severity_counts(hd)))
        result.hosts += 1
        if not validation.ok:
            result.failed.append(hd.name)
        if hd.scan_start and (earliest is None or hd.scan_start < earliest):
            earliest = hd.scan_start
        del hd  # only the compressed blob is kept between hosts
    return staged, earliest


def ingest_file(
    session: Session, request_id: int, path: Path, settings: Settings | None = None
) -> IngestResult:
    """Import a .nessus file into ``request_id`` (all-or-nothing).

    Phase 1 parses and compresses every host with no write transaction open, so the
    SQLite write lock is not held while a large file is parsed. Phase 2 replaces the
    request's hosts and updates the request in one short transaction.
    """
    settings = settings or get_settings()
    path = Path(path)
    request = session.get(Request, request_id)
    request.status = "importing"
    request.error = None
    client_id = request.client_id
    session.commit()
    result = IngestResult()
    try:
        staged, earliest = _parse(path, result)
        if not staged:
            raise NessusParseError(
                "the file contains no scanned hosts (was the scan empty or still running?)")
        session.rollback()  # make sure phase 2 starts a fresh, short transaction
        session.execute(delete(Host).where(Host.request_id == request_id))
        inv_map = {
            e.ip: e.server_name
            for e in session.scalars(select(InventoryEntry).where(InventoryEntry.client_id == client_id))
            if e.server_name
        }
        added = []
        for st in staged:
            norm_ip = _norm(st.ip) or st.ip
            server_name = inv_map.get(norm_ip) or st.fqdn or None
            host = Host(
                request_id=request_id,
                name=st.name,
                ip=st.ip,
                fqdn=st.fqdn,
                os=st.os,
                validation_ok=st.validation_ok,
                validation_errors=st.validation_errors,
                server_name=server_name,
                data_gz=st.data_gz,
                sev_counts=st.sev_counts,
            )
            session.add(host)
            added.append(host)
        del staged
        request = session.get(Request, request_id)
        request.scan_start = earliest
        request.status = "imported"
        session.commit()
        invalidate_disk_usage_cache()
        for host in added:
            session.expunge(host)  # the blobs are not needed after the commit
        del added
    except NessusParseError as e:
        log.warning("request %s: invalid Nessus file: %s", request_id, e)
        _fail(session, request_id, f"Invalid Nessus file: {e}")
        return IngestResult()
    except Exception:  # noqa: BLE001 - any ingest failure must be recorded, not raised
        log.exception("request %s: import failed", request_id)
        _fail(session, request_id, IMPORT_FAILED)
        return IngestResult()
    # Only after the import is durably committed is the upload removed.
    if settings.auto_delete_nessus and not result.failed:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            return result  # keep nessus_path so the file stays referenced
        try:
            request.nessus_path = None
            session.commit()
        except Exception:  # noqa: BLE001 - import already committed
            session.rollback()
    return result
