"""Client master data: field validation and delete impact."""
from __future__ import annotations

import re
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from nessus_report.db.models import Request

BRAND_COLOR = re.compile(r"#[0-9A-Fa-f]{6}")
COVERS = ("A", "B", "C")


class ClientFormError(ValueError):
    """A client field is invalid; the message is safe to show to the user."""


@dataclass
class ClientFields:
    name: str
    brand_color: str
    default_cover: str


def validate_client(name: str, brand_color: str, default_cover: str) -> ClientFields:
    name = (name or "").strip()
    if not name:
        raise ClientFormError("Enter a client name.")
    if len(name) > 200:
        raise ClientFormError("Client name must be 200 characters or fewer.")
    if not BRAND_COLOR.fullmatch(brand_color or ""):
        raise ClientFormError("Brand colour must be a hex colour such as #0B6E79.")
    if default_cover not in COVERS:
        raise ClientFormError("Default cover must be A, B or C.")
    return ClientFields(name, brand_color, default_cover)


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
