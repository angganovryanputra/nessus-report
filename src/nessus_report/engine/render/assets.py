from __future__ import annotations

import base64
from functools import lru_cache
from importlib.resources import files
from pathlib import Path

_MIME = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg"}
_PKG = "nessus_report.engine.render"


@lru_cache(maxsize=64)
def _cached_data_uri(resolved: str, mtime_ns: int, size: int) -> str:
    data = Path(resolved).read_bytes()
    for magic, mime in _MIME.items():
        if data.startswith(magic):
            return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"
    raise ValueError(f"{resolved}: logo must be a PNG or JPEG image")


def logo_data_uri(path: Path) -> str:
    """PNG/JPEG file -> data URI (type sniffed from magic bytes, cached by mtime/size).

    Raises ValueError when the file is not a PNG or JPEG image.
    """
    p = Path(path)
    st = p.stat()
    return _cached_data_uri(str(p.resolve()), st.st_mtime_ns, st.st_size)


@lru_cache(maxsize=1)
def pgncom_logo_uri() -> str | None:
    """Bundled transparent PGNCOM corporate logo as a PNG data URI."""
    try:
        res = files(_PKG) / "assets" / "pgncom-logo.png"
        data = res.read_bytes()
    except (FileNotFoundError, OSError):
        return None
    return f"data:image/png;base64,{base64.b64encode(data).decode('ascii')}"


def default_consultant_logo_uri(consultant_name: str | None) -> str | None:
    """Return the bundled PGNCOM logo when the consultant is PGNCOM and has no custom logo."""
    if consultant_name and "pgncom" in consultant_name.lower():
        return pgncom_logo_uri()
    return None
