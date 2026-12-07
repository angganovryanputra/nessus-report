"""Security & governance audit trail persisted in SQLite."""
from __future__ import annotations

import csv
import io
import re
from typing import Any

from sqlalchemy.orm import Session

from nessus_report.db.models import AuditEvent, User

_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_FORMULA = ("=", "+", "-", "@", "\t", "\r", "\n")


def _clean(text: str | None, limit: int = 500) -> str | None:
    if text is None:
        return None
    s = _CTRL.sub(" ", text).strip()
    return s[:limit] if s else None


def _csv_cell(val: str | None) -> str:
    s = (val or "")
    if s.startswith(_FORMULA) or s.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + s
    return s


def record_event(
    session: Session,
    *,
    action: str,
    actor: User | None = None,
    actor_username: str | None = None,
    target_type: str | None = None,
    target_id: Any = None,
    detail: str | None = None,
    ip_address: str | None = None,
    request: Any = None,
) -> AuditEvent:
    """Append an AuditEvent row to ``session`` (caller commits, or uses a separate commit)."""
    ip = ip_address
    if ip is None and request is not None:
        client = getattr(request, "client", None)
        if client is not None:
            ip = client.host
    uname = (actor.username if actor is not None else actor_username) or "system"
    ev = AuditEvent(
        actor_id=actor.id if actor is not None else None,
        actor_username=uname[:100],
        action=action[:64],
        target_type=target_type[:50] if target_type else None,
        target_id=str(target_id)[:100] if target_id is not None else None,
        detail=_clean(detail, 500),
        ip_address=ip[:64] if ip else None,
    )
    session.add(ev)
    return ev


def export_audit_csv(events: list[AuditEvent]) -> bytes:
    """Serialize audit events as formula-safe UTF-8 BOM CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["id", "timestamp_utc", "actor", "action", "target_type", "target_id", "ip_address", "detail"])
    for ev in events:
        writer.writerow([
            ev.id,
            ev.created_at.isoformat() if ev.created_at else "",
            _csv_cell(ev.actor_username),
            _csv_cell(ev.action),
            _csv_cell(ev.target_type),
            _csv_cell(ev.target_id),
            _csv_cell(ev.ip_address),
            _csv_cell(ev.detail),
        ])
    return buf.getvalue().encode("utf-8-sig")
