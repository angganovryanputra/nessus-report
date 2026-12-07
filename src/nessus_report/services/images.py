"""Uploaded brand images (client logos, cover images, consultant logo).

Only PNG and JPEG are accepted, decided by magic bytes rather than the filename or the
browser's content type. Files are stored as ``data_dir/assets/<uuid hex>.<ext>`` and the
database keeps only that bare file name.
"""
from __future__ import annotations

import io
import logging
import re
import uuid
from pathlib import Path

from PIL import Image, ImageOps, UnidentifiedImageError

from nessus_report.config import Settings

log = logging.getLogger(__name__)

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000  # guard against decompression bombs
_RESIZE_BYTES_THRESHOLD = 256 * 1024
ASSET_NAME = re.compile(r"[0-9a-f]{32}\.(?:png|jpg)")
_MAGIC = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"))

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class ImageError(ValueError):
    """The upload is not an acceptable image."""


def sniff(data: bytes) -> str | None:
    for magic, ext in _MAGIC:
        if data.startswith(magic):
            return ext
    return None


def validate_image(data: bytes) -> str:
    """Return the file extension for an acceptable image, else raise ImageError."""
    if len(data) > MAX_IMAGE_BYTES:
        raise ImageError("Images must be 5 MB or smaller.")
    ext = sniff(data)
    if ext is None:
        raise ImageError("Images must be PNG or JPG files.")
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.verify()
    except Image.DecompressionBombError:
        raise ImageError("Image resolution is too large.") from None
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        raise ImageError("Images must be valid PNG or JPG files.") from None
    return ext


def _optimize_image(data: bytes, ext: str, max_dim: int, prefer_jpeg: bool) -> tuple[bytes, str]:
    """Resize large images for A4 print density; preserve small non-rotated images byte-for-byte."""
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            orientation = im.getexif().get(274, 1)
            if orientation == 1 and len(data) <= _RESIZE_BYTES_THRESHOLD and max(im.size) <= max_dim:
                return data, ext
            im = ImageOps.exif_transpose(im)
            if max(im.size) > max_dim:
                im.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            if prefer_jpeg and ext == "jpg":
                if im.mode not in ("RGB", "L"):
                    im = im.convert("RGB")
                im.save(buf, format="JPEG", quality=85, optimize=True)
                return buf.getvalue(), "jpg"
            if ext == "jpg":
                if im.mode not in ("RGB", "L"):
                    im = im.convert("RGB")
                im.save(buf, format="JPEG", quality=88, optimize=True)
                return buf.getvalue(), "jpg"
            im.save(buf, format="PNG", optimize=True)
            return buf.getvalue(), "png"
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        return data, ext


def assets_dir(settings: Settings) -> Path:
    return Path(settings.data_dir) / "assets"


def save_image(
    settings: Settings,
    data: bytes,
    *,
    max_dim: int = 1600,
    prefer_jpeg: bool = False,
) -> str:
    """Validate, optionally resize/compress, and atomically store an image; returns filename."""
    ext = validate_image(data)
    out_bytes, out_ext = _optimize_image(data, ext, max_dim=max_dim, prefer_jpeg=prefer_jpeg)
    d = assets_dir(settings)
    d.mkdir(parents=True, exist_ok=True)
    name = f"{uuid.uuid4().hex}.{out_ext}"
    dest = d / name
    tmp = d / f"{name}.tmp"
    try:
        tmp.write_bytes(out_bytes)
        tmp.replace(dest)
    finally:
        tmp.unlink(missing_ok=True)
    return name


def asset_path(settings: Settings, name: str | None) -> Path | None:
    """Path of a stored asset, or None if the name is not one we generate."""
    if not name or not ASSET_NAME.fullmatch(name):
        return None
    return assets_dir(settings) / name


def delete_image(settings: Settings, name: str | None) -> None:
    p = asset_path(settings, name)
    if p is None:
        return
    try:
        p.unlink(missing_ok=True)
    except OSError:
        log.warning("failed to remove asset %s", p, exc_info=True)
