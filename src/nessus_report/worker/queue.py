from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import bindparam, case, delete, exists, func, select, text, update
from sqlalchemy.orm import Session

from nessus_report.db.models import Host, Report, Request, UTCDateTime, utcnow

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


def revert_cancelled(session: Session, report_id: int) -> bool:
    """Return a report interrupted by worker shutdown to pending without burning an attempt."""
    n = session.execute(
        update(Report)
        .where(Report.id == report_id, Report.status == "running")
        .values(
            status="pending",
            started_at=None,
            attempts=case((Report.attempts > 0, Report.attempts - 1), else_=0),
        )
    ).rowcount
    session.commit()
    return bool(n)


def _finalize_orphaned_generating(session: Session) -> None:
    """Finalize any Request left in `generating` when zero pending/running reports remain."""
    from nessus_report.services.generate import finalize_if_done

    has_open = exists(
        select(Report.id)
        .join(Host, Host.id == Report.host_id)
        .where(Host.request_id == Request.id, Report.status.in_(("pending", "running")))
    )
    orphaned = list(
        session.scalars(select(Request.id).where(Request.status == "generating", ~has_open)).all()
    )
    for rid in orphaned:
        finalize_if_done(session, rid, commit=False)


MAX_ATTEMPTS = 3
TOO_MANY_ATTEMPTS = "too many attempts"
STALE_RUNNING_AFTER = timedelta(minutes=30)


def requeue_stale(session: Session) -> int:
    """Startup recovery: `running` jobs go back to `pending`; after MAX_ATTEMPTS they fail."""
    from nessus_report.services.generate import finalize_if_done

    failed_requests = set(session.scalars(
        select(Host.request_id).join(Report, Report.host_id == Host.id)
        .where(Report.status == "running", Report.attempts >= MAX_ATTEMPTS)
    ).all())
    session.execute(update(Report).where(
        Report.status == "running", Report.attempts >= MAX_ATTEMPTS).values(
        status="failed", error=TOO_MANY_ATTEMPTS, finished_at=utcnow()),
        execution_options={"synchronize_session": False})
    res = session.execute(update(Report).where(Report.status == "running").values(
        status="pending", started_at=None),
        execution_options={"synchronize_session": False})
    for rid in failed_requests:
        finalize_if_done(session, rid, commit=False)
    _finalize_orphaned_generating(session)
    session.commit()
    return res.rowcount


def cancel_pending(session: Session, request_id: int) -> int:
    """Cancel pending (unclaimed) reports for a request and update request status."""
    pending_ids = list(session.scalars(
        select(Report.id).join(Host, Host.id == Report.host_id)
        .where(Host.request_id == request_id, Report.status == "pending")
    ).all())
    removed = 0
    if pending_ids:
        removed = session.execute(
            delete(Report).where(Report.id.in_(pending_ids), Report.status == "pending")
        ).rowcount
    req = session.get(Request, request_id, populate_existing=True)
    if req is not None and req.status == "generating":
        open_running = session.scalar(
            select(func.count()).select_from(Report).join(Host, Host.id == Report.host_id)
            .where(Host.request_id == request_id, Report.status == "running")
        ) or 0
        if not open_running:
            finished_n = session.scalar(
                select(func.count()).select_from(Report).join(Host, Host.id == Report.host_id)
                .where(Host.request_id == request_id, Report.status.in_(("done", "failed")))
            ) or 0
            req.status = "generated" if finished_n else "imported"
    session.commit()
    return removed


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
    _finalize_orphaned_generating(session)
    session.commit()
    return n
