"""The Nessus connection: from the environment, else from the encrypted ``settings`` row."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Literal

import httpx
from sqlalchemy.orm import Session

from nessus_report.config import Settings
from nessus_report.db.models import Setting
from nessus_report.integrations.nessus import NessusClient
from nessus_report.services import secrets

SETTING_KEY = "nessus_connection"


@dataclass(frozen=True)
class NessusConn:
    url: str
    access_key: str = field(repr=False)
    secret_key: str = field(repr=False)
    verify: bool
    source: Literal["env", "db"]


def _env_conn(settings: Settings) -> NessusConn | None:
    if settings.nessus_url and settings.nessus_access_key and settings.nessus_secret_key:
        return NessusConn(settings.nessus_url.rstrip("/"), settings.nessus_access_key,
                          settings.nessus_secret_key, settings.nessus_verify_tls, "env")
    return None


def _stored(session: Session) -> dict | None:
    row = session.get(Setting, SETTING_KEY)
    return row.value if row is not None and isinstance(row.value, dict) else None


def _db_conn(session: Session, settings: Settings) -> NessusConn | None:
    data = _stored(session)
    if not data:
        return None
    try:
        access = secrets.decrypt(settings, data["access_key_enc"])
        secret = secrets.decrypt(settings, data["secret_key_enc"])
        url = data["url"]
    except (KeyError, TypeError):
        return None
    if access is None or secret is None or not url:
        return None
    return NessusConn(url, access, secret, bool(data.get("verify_tls", False)), "db")


def resolve_conn(session: Session, settings: Settings) -> NessusConn | None:
    return _env_conn(settings) or _db_conn(session, settings)


def conn_status(session: Session, settings: Settings) -> Literal["env", "db", "unreadable", "none"]:
    if _env_conn(settings):
        return "env"
    if _stored(session) is None:
        return "none"
    return "db" if _db_conn(session, settings) else "unreadable"


def save_conn(session: Session, settings: Settings, url: str, access_key: str,
              secret_key: str, verify: bool) -> None:
    value = {
        "url": url.strip().rstrip("/"),
        "verify_tls": bool(verify),
        "access_key_enc": secrets.encrypt(settings, access_key),
        "secret_key_enc": secrets.encrypt(settings, secret_key),
    }
    row = session.get(Setting, SETTING_KEY)
    if row is None:
        session.add(Setting(key=SETTING_KEY, value=value))
    else:
        row.value = value
    session.flush()


def clear_conn(session: Session) -> None:
    row = session.get(Setting, SETTING_KEY)
    if row is not None:
        session.delete(row)
        session.flush()


def key_hint(session: Session, settings: Settings) -> str | None:
    conn = resolve_conn(session, settings)
    return conn.access_key[-4:] if conn else None


def open_client(
    conn: NessusConn,
    transport: httpx.BaseTransport | None = None,
    max_bytes: int | None = None,
    stop_event: threading.Event | None = None,
) -> NessusClient:
    return NessusClient(
        conn.url,
        conn.access_key,
        conn.secret_key,
        verify=conn.verify,
        transport=transport,
        max_bytes=max_bytes,
        stop_event=stop_event,
    )
