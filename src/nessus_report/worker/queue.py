from __future__ import annotations

from sqlalchemy import text, update
from sqlalchemy.orm import Session

from nessus_report.db.models import Report, utcnow

_CLAIM = text(
    "UPDATE reports SET status='running', attempts = attempts + 1 "
    "WHERE id = (SELECT id FROM reports WHERE status='pending' ORDER BY id LIMIT 1) "
    "AND status='pending' RETURNING id"
)


def claim_next(session: Session) -> Report | None:
    """Atomically flip the oldest pending report to running (single statement, own txn)."""
    session.rollback()  # end any open read txn so the claim is its own short transaction
    row = session.execute(_CLAIM).first()
    session.commit()
    if row is None:
        return None
    return session.get(Report, row[0], populate_existing=True)


def complete(session: Session, report_id: int, pdf_path: str, size: int,
             commit: bool = True) -> None:
    session.execute(update(Report).where(Report.id == report_id).values(
        status="done", pdf_path=pdf_path, size=size, error=None, finished_at=utcnow()))
    if commit:
        session.commit()


def fail(session: Session, report_id: int, error: str, commit: bool = True) -> None:
    session.execute(update(Report).where(Report.id == report_id).values(
        status="failed", error=error, finished_at=utcnow()))
    if commit:
        session.commit()


MAX_ATTEMPTS = 3


def requeue_stale(session: Session) -> int:
    """Startup recovery: `running` jobs go back to `pending`; after MAX_ATTEMPTS they fail."""
    session.execute(update(Report).where(
        Report.status == "running", Report.attempts >= MAX_ATTEMPTS).values(
        status="failed", error="too many attempts", finished_at=utcnow()))
    res = session.execute(update(Report).where(Report.status == "running").values(status="pending"))
    session.commit()
    return res.rowcount
