from __future__ import annotations

import base64
from pathlib import Path

_MIME = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg"}


def logo_data_uri(path: Path) -> str:
    """PNG/JPEG file -> data URI (type sniffed from magic bytes, not the extension).

    Raises ValueError when the file is not a PNG or JPEG image.
    """
    data = Path(path).read_bytes()
    for magic, mime in _MIME.items():
        if data.startswith(magic):
            return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"
    raise ValueError(f"{path}: logo must be a PNG or JPEG image")
