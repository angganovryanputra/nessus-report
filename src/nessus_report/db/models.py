from __future__ import annotations

import json
import zlib
from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from nessus_report.engine.models import HostData


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def compress_host(h: HostData) -> bytes:
    """The ``Host.data_gz`` encoding of a parsed host (zlib-compressed JSON)."""
    return zlib.compress(json.dumps(h.to_dict()).encode("utf-8"))


class Base(DeclarativeBase):
    pass


class UTCDateTime(TypeDecorator):
    """Stores UTC naive in SQLite; always returns timezone-aware UTC."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc)


def _dt() -> Mapped[datetime]:
    return mapped_column(UTCDateTime, default=utcnow)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    role: Mapped[str] = mapped_column(String(20), default="operator")
    created_at: Mapped[datetime] = _dt()

    @property
    def effective_role(self) -> str:
        """Resolved role across legacy `is_admin` rows and explicit 3-tier `role`."""
        if self.is_admin:
            return "admin"
        if self.role in ("admin", "operator", "viewer"):
            return self.role
        return "operator"

    @property
    def can_edit(self) -> bool:
        """True for admins and operators; False for read-only viewers."""
        return self.effective_role in ("admin", "operator")


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=True)


class Client(Base):
    __tablename__ = "clients"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    logo_path: Mapped[str | None] = mapped_column(String(500))
    brand_color: Mapped[str] = mapped_column(String(20), default="#0B6E79")
    default_cover: Mapped[str] = mapped_column(String(10), default="A")
    cover_image_path: Mapped[str | None] = mapped_column(String(500))
    report_title: Mapped[str | None] = mapped_column(String(200))
    footer_text: Mapped[str | None] = mapped_column(String(300))
    doc_number_pattern: Mapped[str | None] = mapped_column(String(200))
    default_classification: Mapped[str | None] = mapped_column(String(50))
    report_language: Mapped[str | None] = mapped_column(String(8))
    created_at: Mapped[datetime] = _dt()

    inventory: Mapped[list[InventoryEntry]] = relationship(
        back_populates="client", cascade="all, delete-orphan", passive_deletes=True
    )


class InventoryEntry(Base):
    __tablename__ = "inventory_entries"
    __table_args__ = (UniqueConstraint("client_id", "ip"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    ip: Mapped[str] = mapped_column(String(64))
    server_name: Mapped[str | None] = mapped_column(String(200))
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utcnow, onupdate=utcnow
    )

    client: Mapped[Client] = relationship(back_populates="inventory")


class Request(Base):
    __tablename__ = "requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="RESTRICT"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # new | retest
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("requests.id", ondelete="RESTRICT"))
    ticket_no: Mapped[str] = mapped_column(String(100))
    requester: Mapped[str] = mapped_column(String(200))
    assessor: Mapped[str] = mapped_column(String(200))
    report_date: Mapped[date] = mapped_column(Date)
    classification: Mapped[str] = mapped_column(String(50), default="Confidential")
    cover: Mapped[str | None] = mapped_column(String(10))
    cover_color: Mapped[str | None] = mapped_column(String(20))
    report_language: Mapped[str | None] = mapped_column(String(8))
    nessus_scan_id: Mapped[int | None] = mapped_column(Integer)
    nessus_history_id: Mapped[int | None] = mapped_column(Integer)
    # draft|waiting_scan|importing|imported|generating|generated|archived|failed
    status: Mapped[str] = mapped_column(String(20), index=True)
    source_filename: Mapped[str | None] = mapped_column(String(500))
    nessus_path: Mapped[str | None] = mapped_column(String(500))
    zip_path: Mapped[str | None] = mapped_column(String(500))
    rollup_pdf_path: Mapped[str | None] = mapped_column(String(500))
    scan_start: Mapped[datetime | None] = mapped_column(UTCDateTime)
    details_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _dt()

    client: Mapped[Client] = relationship()
    hosts: Mapped[list[Host]] = relationship(
        back_populates="request", cascade="all, delete-orphan", passive_deletes=True
    )


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (UniqueConstraint("request_id", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    ip: Mapped[str] = mapped_column(String(64))
    fqdn: Mapped[str | None] = mapped_column(String(255))
    os: Mapped[str | None] = mapped_column(String(255))
    server_name: Mapped[str | None] = mapped_column(String(200))
    selected: Mapped[bool] = mapped_column(Boolean, default=True)
    validation_ok: Mapped[bool] = mapped_column(Boolean, default=True)
    validation_errors: Mapped[Any] = mapped_column(JSON, default=list)
    data_gz: Mapped[bytes] = mapped_column(LargeBinary, default=b"", deferred=True)
    sev_counts: Mapped[Any] = mapped_column(JSON, nullable=True)

    request: Mapped[Request] = relationship(back_populates="hosts")
    reports: Mapped[list[Report]] = relationship(
        back_populates="host", cascade="all, delete-orphan", passive_deletes=True
    )

    def store(self, h: HostData) -> None:
        self.data_gz = compress_host(h)

    def load(self) -> HostData:
        return HostData.from_dict(json.loads(zlib.decompress(self.data_gz).decode("utf-8")))


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # new | retest
    status: Mapped[str] = mapped_column(String(10), default="pending", index=True)
    pdf_path: Mapped[str | None] = mapped_column(String(500))
    size: Mapped[int | None] = mapped_column(Integer)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = _dt()
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # set when claimed
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    host: Mapped[Host] = relationship(back_populates="reports")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = _dt()
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username: Mapped[str] = mapped_column(String(100), default="system")
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
