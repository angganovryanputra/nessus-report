from __future__ import annotations

import logging

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from nessus_report.config import Settings
from nessus_report.db.models import Request
from nessus_report.integrations.nessus import NessusClient, NessusError
from nessus_report.services.ingest import IMPORT_FAILED, ingest_file

log = logging.getLogger(__name__)

# Nessus scan states that will never become "completed" on their own.
_DEAD_STATUSES = frozenset({"canceled", "aborted", "stopped", "empty"})


def _fail(session: Session, request_id: int, message: str) -> None:
    session.rollback()
    request = session.get(Request, request_id)
    if request is not None:
        request.status = "failed"
        request.error = message
        session.commit()


def watch_once(
    session: Session,
    settings: Settings,
    client: NessusClient | None,
    poll: float = 5.0,
    timeout: float = 1800,
) -> list[int]:
    """Import every waiting request whose linked scan is completed.

    Synchronous; callers run it in a thread. Returns the ids that were handed to ingest.
    """
    if client is None:
        return []
    waiting = list(session.scalars(
        select(Request.id).where(
            Request.status == "waiting_scan", Request.nessus_scan_id.is_not(None)
        )
    ))
    if not waiting:
        return []
    try:
        status_by_id = {s.id: s.status for s in client.list_scans()}
    except NessusError as e:
        log.warning("Nessus scan listing failed: %s", e)
        return []
    uploads = settings.data_dir / "uploads"
    ingested: list[int] = []
    for rid in waiting:
        try:
            request = session.get(Request, rid)
            if request is None or request.nessus_scan_id is None:
                continue
            scan_status = status_by_id.get(request.nessus_scan_id)
            has_history = request.nessus_history_id is not None
            if not has_history and scan_status in _DEAD_STATUSES:
                _fail(session, rid,
                      f"Nessus scan {request.nessus_scan_id} ended with status '{scan_status}'")
                continue
            if not has_history and scan_status != "completed":
                continue
            claimed = session.execute(
                update(Request)
                .where(Request.id == rid, Request.status == "waiting_scan")
                .values(status="importing")
            )
            session.commit()
            if claimed.rowcount == 0:
                continue
            uploads.mkdir(parents=True, exist_ok=True)
            final = uploads / f"{rid}.nessus"
            part = uploads / f"{rid}.nessus.part"
            try:
                client.export_nessus(request.nessus_scan_id, part, poll=poll, timeout=timeout,
                                     history_id=request.nessus_history_id)
                part.replace(final)
            except BaseException:
                part.unlink(missing_ok=True)
                raise
            request.nessus_path = str(final)
            session.commit()
            ingest_file(session, rid, final, settings=settings)
            ingested.append(rid)
        except NessusError as e:  # messages carry no secrets (method, path, status only)
            log.warning("request %s: Nessus export failed: %s", rid, e)
            _fail(session, rid, f"Nessus export failed: {e}")
        except Exception:  # noqa: BLE001 - one request must not stop the others
            log.exception("request %s: Nessus import failed", rid)
            _fail(session, rid, IMPORT_FAILED)
    return ingested
