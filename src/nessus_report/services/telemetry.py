"""Read-only aggregate telemetry for the /overview 3D dashboard.

Only scalar columns are selected; ``Host.data_gz`` is never loaded.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from nessus_report.db.models import Client, Host
from nessus_report.db.models import Request as Req

# Must match web.routes.requests.STATUS_LABELS (asserted in tests).
STATUSES = ("draft", "waiting_scan", "importing", "imported", "generating",
            "generated", "archived", "failed")
ACTIVE_STATUSES = ("waiting_scan", "importing", "generating")  # in-flight work
COMPLETED_STATUSES = ("generated", "archived")
_RISK_SATURATION = 100.0


def _counts(sev: Any) -> tuple[int, int, int]:
    """(critical, high, medium) from a ``sev_counts`` JSON value; NULL/garbage -> zeros."""
    if not isinstance(sev, dict):
        return 0, 0, 0

    def n(key: str) -> int:
        try:
            return max(0, int(sev.get(key) or 0))
        except (TypeError, ValueError):
            return 0

    return n("4"), n("3"), n("2")


def _risk_index(c: int, h: int, m: int, hosts: int) -> int:
    """0-100 score: weighted findings (critical 10, high 4, medium 1) averaged per host,
    saturating at 100 weighted points per host. 0 when there are no hosts."""
    if hosts <= 0:
        return 0
    per_host = (c * 10 + h * 4 + m) / hosts
    return min(100, round(per_host / _RISK_SATURATION * 100))


def build_overview_telemetry(session: Session, client_id: int | None = None,
                             status: str | None = None, max_nodes: int = 150) -> dict[str, Any]:
    """Aggregate KPIs, per-client rollups and the top ``max_nodes`` hosts by risk.

    ``client_id``/``status`` filter KPIs, clients and nodes; ``filters`` always lists all
    clients and statuses. ``active_queue`` counts requests in ACTIVE_STATUSES,
    ``completed_requests`` those in COMPLETED_STATUSES. Requests without hosts still count.
    Each node carries ``label`` (server name, else FQDN, else IP) and the raw ``fqdn``
    (may be None). ``clients`` lists only clients with at least one matching request.
    """
    all_clients = session.execute(select(Client.id, Client.name).order_by(Client.name)).all()

    req_q = select(Req.id, Req.client_id, Req.status)
    if client_id is not None:
        req_q = req_q.where(Req.client_id == client_id)
    if status is not None:
        req_q = req_q.where(Req.status == status)
    reqs = session.execute(req_q).all()

    host_rows = []
    if reqs:
        host_q = (
            select(Host.id, Host.request_id, Host.ip, Host.fqdn, Host.server_name, Host.os,
                   Host.validation_ok, Host.sev_counts, Req.ticket_no, Req.status, Req.kind,
                   Client.id.label("client_id"), Client.name.label("client_name"),
                   Client.brand_color)
            .join(Req, Req.id == Host.request_id)
            .join(Client, Client.id == Req.client_id)
        )
        if client_id is not None:
            host_q = host_q.where(Req.client_id == client_id)
        if status is not None:
            host_q = host_q.where(Req.status == status)
        host_rows = session.execute(host_q).all()

    clients: dict[int, dict[str, Any]] = {}
    for c in session.execute(select(Client.id, Client.name, Client.brand_color)
                             .order_by(Client.name)).all():
        if client_id is not None and c.id != client_id:
            continue
        clients[c.id] = {"id": c.id, "name": c.name, "brand_color": c.brand_color,
                         "request_count": 0, "host_count": 0, "critical": 0, "high": 0,
                         "medium": 0}
    for r in reqs:
        clients[r.client_id]["request_count"] += 1

    crit = high = med = 0
    nodes = []
    for row in host_rows:
        c, h, m = _counts(row.sev_counts)
        crit, high, med = crit + c, high + h, med + m
        agg = clients[row.client_id]
        agg["host_count"] += 1
        agg["critical"] += c
        agg["high"] += h
        agg["medium"] += m
        nodes.append(((c * 10 + h * 4 + m, c, h, m), {
            "host_id": row.id, "request_id": row.request_id, "ticket_no": row.ticket_no,
            "client_id": row.client_id, "client_name": row.client_name,
            "brand_color": row.brand_color, "status": row.status, "kind": row.kind,
            "ip": row.ip, "label": row.server_name or row.fqdn or row.ip,
            "fqdn": row.fqdn, "os": row.os,
            "critical": c, "high": h, "medium": m, "validation_ok": bool(row.validation_ok),
        }))
    nodes.sort(key=lambda t: t[0], reverse=True)

    statuses = [r.status for r in reqs]
    return {
        "kpis": {
            "total_requests": len(reqs),
            "active_queue": sum(s in ACTIVE_STATUSES for s in statuses),
            "completed_requests": sum(s in COMPLETED_STATUSES for s in statuses),
            "total_hosts": len(host_rows),
            "critical": crit, "high": high, "medium": med,
            "risk_index": _risk_index(crit, high, med, len(host_rows)),
        },
        "clients": [c for c in clients.values() if c["request_count"]],
        "nodes": [n for _, n in nodes[:max(0, max_nodes)]],
        "filters": {"clients": [{"id": c.id, "name": c.name} for c in all_clients],
                    "statuses": list(STATUSES)},
    }
