from __future__ import annotations

import csv
import io
import ipaddress
import re

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from nessus_report.db.models import Host, InventoryEntry, Request

_SPLIT = re.compile(r"[\t,;]")
MAX_SERVER_NAME = 200


class InventoryError(ValueError):
    """Invalid inventory CSV or table input."""


def _norm(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def resolve_server_name(session: Session, client_id: int, ip: str, fqdn: str | None) -> str | None:
    ip = _norm(ip) or ip
    entry = session.scalar(
        select(InventoryEntry).where(InventoryEntry.client_id == client_id, InventoryEntry.ip == ip)
    )
    if entry is not None and entry.server_name:
        return entry.server_name
    return fqdn or None


def _upsert_inventory(session: Session, client_id: int, names: dict[str, str]) -> None:
    """names are normalised IPs; a blank name clears the inventory entry."""
    existing = {
        e.ip: e
        for e in session.scalars(select(InventoryEntry).where(InventoryEntry.client_id == client_id))
    }
    for ip, name in names.items():
        entry = existing.get(ip)
        if not name:
            if entry is not None:
                session.delete(entry)
        elif entry is None:
            session.add(InventoryEntry(client_id=client_id, ip=ip, server_name=name))
        else:
            entry.server_name = name


def upsert_names(session: Session, request_id: int, names: dict[str, str]) -> None:
    request = session.get(Request, request_id)
    if request is None:
        raise ValueError(f"request {request_id} not found")
    clean: dict[str, str] = {}
    for ip, name in names.items():
        n = _norm(ip)
        if n is not None:
            clean[n] = (name or "").strip()
    for host in session.scalars(select(Host).where(Host.request_id == request_id)):
        n = _norm(host.ip)
        if n in clean:
            host.server_name = clean[n][:MAX_SERVER_NAME] or None
    _upsert_inventory(session, request.client_id, {k: v[:MAX_SERVER_NAME] for k, v in clean.items()})
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise InventoryError("Could not update inventory due to a concurrent edit.") from None


def set_client_names(session: Session, client_id: int, names: dict[str, str]) -> int:
    """Set inventory names for a client (blank clears); invalid IPs are skipped."""
    clean: dict[str, str] = {}
    for ip, name in names.items():
        n = _norm(ip)
        if n is not None:
            clean[n] = (name or "").strip()[:MAX_SERVER_NAME]
    _upsert_inventory(session, client_id, clean)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise InventoryError("Could not update inventory due to a concurrent edit.") from None
    return len(clean)


def parse_bulk_names(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = _SPLIT.split(line, maxsplit=1)
        if len(parts) != 2:
            continue
        ip, name = _norm(parts[0]), parts[1].strip()[:MAX_SERVER_NAME]
        if name and ip:
            out[ip] = name
    return out


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n")


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formulas (CSV injection) with a leading apostrophe."""
    return "'" + value if (value.startswith(_FORMULA_START) or value.lstrip().startswith(("=", "+", "-", "@"))) else value


def _csv_unsafe(value: str) -> str:
    """Undo ``_csv_safe`` so export -> import round-trips exactly."""
    if value.startswith("'") and (value[1:].startswith(_FORMULA_START) or value[1:].lstrip().startswith(("=", "+", "-", "@"))):
        return value[1:]
    return value


def export_inventory_csv(session: Session, client_id: int) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["ip", "server_name"])
    rows = session.scalars(
        select(InventoryEntry).where(InventoryEntry.client_id == client_id).order_by(InventoryEntry.id)
    )
    for e in rows:
        w.writerow([e.ip, _csv_safe(e.server_name or "")])
    return buf.getvalue()


def import_inventory_csv(session: Session, client_id: int, text: str) -> int:
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    fields = {(f or "").strip().lower(): f for f in (reader.fieldnames or [])}
    ip_col = fields.get("ip")
    name_col = fields.get("server_name")
    if ip_col is None or name_col is None:
        raise InventoryError("The CSV file must contain 'ip' and 'server_name' header columns.")
    names: dict[str, str] = {}
    for row in reader:
        ip = _norm(row.get(ip_col) or "")
        name = _csv_unsafe((row.get(name_col) or "").strip())[:MAX_SERVER_NAME]
        if name and ip:
            names[ip] = name
    _upsert_inventory(session, client_id, names)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise InventoryError("Could not import inventory due to a concurrent edit.") from None
    return len(names)
