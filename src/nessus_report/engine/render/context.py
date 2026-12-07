from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Literal

from ..analytics import HostSummary
from ..models import HostData
from ..retest import RetestResult

DEFAULT_BRAND = "#0B6E79"
CONSULTANT_DEFAULT = "PT. PGAS Telekomunikasi Nusantara (PGNCOM)"


@dataclass
class ReportContext:
    consultant_name: str
    consultant_logo: str | None  # data URI (PNG/JPEG)
    client_name: str
    client_logo: str | None  # data URI (PNG/JPEG)
    brand_color: str  # hex "#RRGGBB"
    cover_image: str | None  # data URI (PNG/JPEG)
    cover: Literal["A", "B", "C", "D"]
    doc_number: str | None
    report_date: date
    assessor: str | None
    classification: str
    server_name: str | None
    host: HostData
    summary: HostSummary
    os_family: str
    retest: RetestResult | None = None
    out_of_initial_scope: bool = False
    report_title: str | None = None
    footer_text: str | None = None
    requester: str | None = None
    report_name: str | None = None
    language: str = "en"
    sla_days: dict[str, int] | None = None

    def __post_init__(self) -> None:
        c = (self.cover or "A").strip().upper()
        self.cover = c if c in ("A", "B", "C", "D") else "A"  # type: ignore[assignment]


def _sanitize(name: str | None, keep: str = "") -> str:
    s = re.sub(rf"[^A-Za-z0-9_{re.escape(keep)}-]", "-", name or "")
    return re.sub(r"-+", "-", s).strip("-" + keep)


def build_filename(ip: str, server_name: str | None, retest: bool) -> str:
    """`{IP}_{ServerName}[_Retest].pdf` with both parts reduced to a safe charset.

    The IP keeps inner dots (leading/trailing dots are stripped, so "." and ".."
    cannot survive); every path separator becomes "-", so the name never leaves
    its output folder. An empty server name yields the IP alone.
    """
    parts = [p for p in (_sanitize(ip, keep="."), _sanitize(server_name)) if p]
    if not parts:
        parts = ["host"]
    if retest:
        parts.append("Retest")
    return "_".join(parts) + ".pdf"
