"""Client master data: field validation and delete impact."""
from __future__ import annotations

import re
import string
from dataclasses import dataclass
from datetime import date

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from nessus_report.db.models import Request
from nessus_report.engine.render.covers import COVER_CODES

BRAND_COLOR = re.compile(r"#[0-9A-Fa-f]{6}")
COVERS = COVER_CODES
LANGUAGES = ("en", "id")
DOC_PLACEHOLDERS = ("year", "ticket", "ip", "seq")
PATTERN_ERROR = "Use only {year}, {ticket}, {ip} and {seq} in the document number pattern."
TEXT_LIMITS = (("report_title", "Report title", 200), ("footer_text", "Footer line", 300),
               ("doc_number_pattern", "Document number pattern", 200),
               ("default_classification", "Default classification", 50))


def validate_doc_pattern(pattern: str) -> str | None:
    try:
        for _, field, spec, conv in string.Formatter().parse(pattern):
            if field is None:
                continue
            if field not in DOC_PLACEHOLDERS or spec or conv:
                return PATTERN_ERROR
    except ValueError:
        return PATTERN_ERROR
    return None


def format_doc_number(pattern: str | None, ticket: str, ip: str, report_date: date,
                      seq: int) -> str:
    if not pattern or not pattern.strip():
        return ticket
    return pattern.format(year=report_date.year, ticket=ticket, ip=ip, seq=f"{seq:03d}")


def clean_report_text(values: dict[str, str]) -> dict[str, str | None]:
    """Strip, enforce the length limits and the pattern; empty inputs become None."""
    out: dict[str, str | None] = {}
    for key, label, limit in TEXT_LIMITS:
        v = (values.get(key) or "").strip()
        if len(v) > limit:
            raise ClientFormError(f"{label} must be {limit} characters or fewer.")
        out[key] = v or None
    if out["doc_number_pattern"]:
        err = validate_doc_pattern(out["doc_number_pattern"])
        if err:
            raise ClientFormError(err)
    return out


class ClientFormError(ValueError):
    """A client field is invalid; the message is safe to show to the user."""


@dataclass
class ClientFields:
    name: str
    brand_color: str
    default_cover: str


def validate_hex_color(value: str | None) -> str | None:
    """Upper-cased ``#RRGGBB`` for a valid colour, ``None`` for blank; anything else is an error."""
    v = value or ""
    if not v.strip():
        return None
    if not BRAND_COLOR.fullmatch(v):  # no stripping: "#112233\n" is rejected
        raise ClientFormError("Cover colour must be a hex colour such as #0B6E79.")
    return v.upper()


def validate_client(name: str, brand_color: str, default_cover: str) -> ClientFields:
    name = (name or "").strip()
    if not name:
        raise ClientFormError("Enter a client name.")
    if len(name) > 200:
        raise ClientFormError("Client name must be 200 characters or fewer.")
    if not BRAND_COLOR.fullmatch(brand_color or ""):
        raise ClientFormError("Brand colour must be a hex colour such as #0B6E79.")
    if default_cover not in COVERS:
        raise ClientFormError("Default cover must be one of the listed covers.")
    return ClientFields(name, brand_color, default_cover)


def clean_language(value: str | None) -> str:
    v = (value or "").strip().lower()
    return "id" if v == "id" else "en"


@dataclass
class DeleteImpact:
    requests: int
    retests: int


def delete_impact(session: Session, client_id: int) -> DeleteImpact:
    rows = dict(session.execute(
        select(Request.kind, func.count()).where(Request.client_id == client_id)
        .group_by(Request.kind)
    ).all())
    return DeleteImpact(requests=sum(rows.values()), retests=rows.get("retest", 0))
