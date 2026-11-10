from __future__ import annotations

import csv
import io
import ipaddress
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from nessus_report.db.models import Host, InventoryEntry, Request

_SPLIT = re.compile(r"[\t,;]")


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_server_name(session: Session, client_id: int, ip: str, fqdn: str | None) -> str | None:
    entry = session.scalar(
        select(InventoryEntry).where(InventoryEntry.client_id == client_id, InventoryEntry.ip == ip)
    )
    if entry is not None and entry.server_name:
        return entry.server_name
    return fqdn or None


def _upsert_inventory(session: Session, client_id: int, names: dict[str, str]) -> None:
    existing = {
        e.ip: e
        for e in session.scalars(select(InventoryEntry).where(InventoryEntry.client_id == client_id))
    }
    for ip, name in names.items():
        entry = existing.get(ip)
        if entry is None:
            session.add(InventoryEntry(client_id=client_id, ip=ip, server_name=name))
        else:
            entry.server_name = name


def upsert_names(session: Session, request_id: int, names: dict[str, str]) -> None:
    request = session.get(Request, request_id)
    if request is None:
        raise ValueError(f"request {request_id} not found")
    for host in session.scalars(select(Host).where(Host.request_id == request_id)):
        if host.ip in names:
            host.server_name = names[host.ip]
    _upsert_inventory(session, request.client_id, names)
    session.flush()


def parse_bulk_names(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = _SPLIT.split(line, maxsplit=1)
        if len(parts) != 2:
            continue
        ip, name = parts[0].strip(), parts[1].strip()
        if name and _valid_ip(ip):
            out[ip] = name
    return out


def export_inventory_csv(session: Session, client_id: int) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["ip", "server_name"])
    rows = session.scalars(
        select(InventoryEntry).where(InventoryEntry.client_id == client_id).order_by(InventoryEntry.id)
    )
    for e in rows:
        w.writerow([e.ip, e.server_name or ""])
    return buf.getvalue()


def import_inventory_csv(session: Session, client_id: int, text: str) -> int:
    names: dict[str, str] = {}
    for row in csv.DictReader(io.StringIO(text)):
        ip = (row.get("ip") or "").strip()
        name = (row.get("server_name") or "").strip()
        if name and _valid_ip(ip):
            names[ip] = name
    _upsert_inventory(session, client_id, names)
    session.flush()
    return len(names)
