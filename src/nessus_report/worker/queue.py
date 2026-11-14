from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import bindparam, func, select, text, update
from sqlalchemy.orm import Session

from nessus_report.db.models import Host, Report, UTCDateTime, utcnow

_CLAIM = text(
    "UPDATE reports SET status='running', attempts = attempts + 1, started_at = :now "
    "WHERE id = (SELECT id FROM reports WHERE status='pending' ORDER BY id LIMIT 1) "
    "AND status='pending' RETURNING id"
).bindparams(bindparam("now", type_=UTCDateTime))


def claim_next(session: Session) -> Report | None:
    """Atomically flip the oldest pending report to running (single statement, own txn)."""
    session.rollback()  # end any open read txn so the claim is its own short transaction
    row = session.execute(_CLAIM, {"now": utcnow()}).first()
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


def reset_pending(session: Session, report_id: int) -> bool:
    """Put a report this worker could not finish back in the queue (still `running` only)."""
    n = session.execute(update(Report).where(
        Report.id == report_id, Report.status == "running").values(
        status="pending", started_at=None)).rowcount
    session.commit()
    return bool(n)


MAX_ATTEMPTS = 3
TOO_MANY_ATTEMPTS = "too many attempts"
STALE_RUNNING_AFTER = timedelta(minutes=30)


def requeue_stale(session: Session) -> int:
    """Startup recovery: `running` jobs go back to `pending`; after MAX_ATTEMPTS they fail."""
    session.execute(update(Report).where(
        Report.status == "running", Report.attempts >= MAX_ATTEMPTS).values(
        status="failed", error=TOO_MANY_ATTEMPTS, finished_at=utcnow()))
    res = session.execute(update(Report).where(Report.status == "running").values(status="pending"))
    session.commit()
    return res.rowcount


def requeue_stuck(session: Session, now: datetime | None = None,
                  max_age: timedelta = STALE_RUNNING_AFTER) -> int:
    """Periodic sweep: reports `running` for longer than ``max_age`` go back to `pending`.

    Age is measured from ``started_at`` (set by :func:`claim_next`), falling back to
    ``created_at`` for rows claimed before that column existed. Reports that already used
    MAX_ATTEMPTS fail instead, and their requests are finalised in the same commit.
    Returns the number of reports requeued.
    """
    from nessus_report.services.generate import finalize_if_done

    now = now or utcnow()
    session.rollback()
    stuck = (Report.status == "running",
             func.coalesce(Report.started_at, Report.created_at) < now - max_age)
    failed_requests = set(session.scalars(
        select(Host.request_id).join(Report, Report.host_id == Host.id)
        .where(*stuck, Report.attempts >= MAX_ATTEMPTS)).all())
    session.execute(update(Report).where(*stuck, Report.attempts >= MAX_ATTEMPTS).values(
        status="failed", error=TOO_MANY_ATTEMPTS, finished_at=now),
        execution_options={"synchronize_session": False})
    n = session.execute(update(Report).where(*stuck).values(
        status="pending", started_at=None),
        execution_options={"synchronize_session": False}).rowcount
    for rid in failed_requests:
        finalize_if_done(session, rid, commit=False)
    session.commit()
    return n
