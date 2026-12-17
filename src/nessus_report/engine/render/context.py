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
        self.classification = localize_classification(self.classification, self.language)


# Standard English markings shown in the reader's language; anything else is kept as typed.
_CLASSIFICATION_ID = {
    "confidential": "Rahasia",
    "strictly confidential": "Sangat Rahasia",
    "highly confidential": "Sangat Rahasia",
    "restricted": "Terbatas",
    "internal": "Internal",
    "internal use only": "Hanya untuk Penggunaan Internal",
    "public": "Publik",
}


def localize_classification(value: str | None, lang: str | None) -> str:
    text = (value or "").strip()
    if (lang or "").strip().lower() == "id":
        return _CLASSIFICATION_ID.get(text.lower(), text)
    return text


def host_display_name(server_name: str | None, host: HostData) -> str | None:
    """The name shown next to a host's IP: the assigned server name, else its FQDN."""
    name = (server_name or "").strip() or (host.fqdn or "").strip()
    return name if name and name != host.ip else None


def host_header(server_name: str | None, host: HostData) -> str:
    """``IP · name`` for running page headers, or the bare IP when there is no name."""
    name = host_display_name(server_name, host)
    return f"{host.ip} · {name}" if name else host.ip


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
