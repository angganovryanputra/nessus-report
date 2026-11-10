from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from nessus_report.config import Settings, get_settings
from nessus_report.db.models import Host, Request
from nessus_report.engine.analytics import build_summary
from nessus_report.engine.parser import NessusParseError, iter_hosts
from nessus_report.engine.validate import reconcile
from nessus_report.services.inventory import resolve_server_name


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


def ingest_file(
    session: Session, request_id: int, path: Path, settings: Settings | None = None
) -> IngestResult:
    settings = settings or get_settings()
    path = Path(path)
    request = session.get(Request, request_id)
    request.status = "importing"
    request.error = None
    session.commit()
    result = IngestResult()
    try:
        session.execute(delete(Host).where(Host.request_id == request_id))
        earliest = None
        for hd in iter_hosts(path):
            ref = hd.scan_start.date() if hd.scan_start else date.today()
            summary = build_summary(hd, ref)
            validation = reconcile(hd, summary)
            host = Host(
                request_id=request_id,
                name=hd.name,
                ip=hd.ip,
                fqdn=hd.fqdn,
                os=hd.os,
                validation_ok=validation.ok,
                validation_errors=list(validation.errors),
                server_name=resolve_server_name(session, request.client_id, hd.ip, hd.fqdn),
            )
            host.store(hd)
            session.add(host)
            session.flush()
            session.expunge(host)  # keep memory bounded; transaction stays open
            result.hosts += 1
            if not validation.ok:
                result.failed.append(hd.name)
            if hd.scan_start and (earliest is None or hd.scan_start < earliest):
                earliest = hd.scan_start
        request.scan_start = earliest
        request.status = "imported"
        session.commit()
    except NessusParseError as e:
        _fail(session, request_id, f"Invalid Nessus file: {e}")
        return IngestResult()
    except Exception as e:  # noqa: BLE001 - any ingest failure must be recorded, not raised
        _fail(session, request_id, f"Import failed: {type(e).__name__}: {e}")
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
