"""Uploaded brand images (client logos, cover images, consultant logo).

PNG and JPEG are stored as-is (after optional resizing); WebP, GIF, BMP and TIFF are
converted to PNG, because the report renderer embeds only PNG/JPEG. The type is decided
by magic bytes rather than the filename or the browser's content type. SVG is not
accepted (it can carry scripts and external references). Files are stored as
``data_dir/assets/<uuid hex>.<ext>`` and the database keeps only that bare file name.
"""
from __future__ import annotations

import io
import logging
import re
import uuid
from pathlib import Path

from PIL import Image, ImageChops, ImageOps, UnidentifiedImageError

from nessus_report.config import Settings

log = logging.getLogger(__name__)

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000  # guard against decompression bombs
_RESIZE_BYTES_THRESHOLD = 256 * 1024
ASSET_NAME = re.compile(r"[0-9a-f]{32}\.(?:png|jpg)")
_MAGIC = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"))
# Accepted, but converted to PNG on save.
_CONVERT_MAGIC = ((b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"BM", "bmp"),
                  (b"II*\x00", "tif"), (b"MM\x00*", "tif"))
FORMATS_HINT = "PNG, JPG, WebP, GIF, BMP or TIFF"

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class ImageError(ValueError):
    """The upload is not an acceptable image."""


def sniff(data: bytes) -> str | None:
    for magic, ext in _MAGIC + _CONVERT_MAGIC:
        if data.startswith(magic):
            return ext
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def _looks_like_svg(data: bytes) -> bool:
    head = data[:512].lstrip().lower()
    return head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in data[:2048].lower())


def validate_image(data: bytes) -> str:
    """Return the file extension for an acceptable image, else raise ImageError."""
    if len(data) > MAX_IMAGE_BYTES:
        raise ImageError("Images must be 5 MB or smaller.")
    ext = sniff(data)
    if ext is None:
        if _looks_like_svg(data):
            raise ImageError("SVG logos are not supported; export the logo as PNG (transparent "
                             "background recommended) and upload that.")
        raise ImageError(f"Images must be {FORMATS_HINT} files.")
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.verify()
    except Image.DecompressionBombError:
        raise ImageError("Image resolution is too large.") from None
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        raise ImageError(f"Images must be valid {FORMATS_HINT} files.") from None
    return ext


def _to_png(data: bytes) -> bytes:
    """Convert an accepted non-PNG/JPEG image (first frame) to PNG, keeping transparency."""
    with Image.open(io.BytesIO(data)) as im:
        im.seek(0)
        im = ImageOps.exif_transpose(im)
        if im.mode not in ("RGB", "RGBA", "L", "LA"):
            im = im.convert("RGBA")
        buf = io.BytesIO()
        im.save(buf, format="PNG", optimize=True)
        return buf.getvalue()


def trim_margins(data: bytes, ext: str, pad_ratio: float = 0.02) -> bytes:
    """Crop transparent or flat-colour margins around a logo so it fills its slot.

    A logo exported with generous whitespace otherwise prints visibly smaller than its
    neighbour on the cover. Returns the input unchanged when nothing worth cropping.
    """
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
            im = ImageOps.exif_transpose(im)
            rgba = im.convert("RGBA")
            alpha = rgba.getchannel("A")
            if alpha.getextrema()[0] < 250:
                box = alpha.point(lambda a: 255 if a > 8 else 0).getbbox()
            else:
                rgb = rgba.convert("RGB")
                bg = Image.new("RGB", rgb.size, rgb.getpixel((0, 0)))
                diff = ImageChops.difference(rgb, bg).convert("L")
                box = diff.point(lambda v: 255 if v > 24 else 0).getbbox()
            w, h = rgba.size
            if not box or (box[2] - box[0]) * (box[3] - box[1]) >= 0.94 * w * h:
                return data
            pad = round(max(box[2] - box[0], box[3] - box[1]) * pad_ratio)
            box = (max(0, box[0] - pad), max(0, box[1] - pad), min(w, box[2] + pad), min(h, box[3] + pad))
            out = im.crop(box)
            buf = io.BytesIO()
            if ext == "jpg":
                out.convert("RGB").save(buf, format="JPEG", quality=90, optimize=True)
            else:
                out.save(buf, format="PNG", optimize=True)
            return buf.getvalue()
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        return data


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


def _normalize(data: bytes) -> tuple[bytes, str]:
    """Validate; convert anything but PNG/JPEG to PNG. Returns (bytes, "png" | "jpg")."""
    ext = validate_image(data)
    if ext in ("png", "jpg"):
        return data, ext
    try:
        return _to_png(data), "png"
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        raise ImageError(f"Images must be valid {FORMATS_HINT} files.") from None


def prepare_logo(data: bytes) -> tuple[bytes, str]:
    """Validated, PNG/JPEG, margin-trimmed logo bytes (no resizing, nothing stored)."""
    data, ext = _normalize(data)
    return trim_margins(data, ext), ext


def assets_dir(settings: Settings) -> Path:
    return Path(settings.data_dir) / "assets"


def save_image(
    settings: Settings,
    data: bytes,
    *,
    max_dim: int = 1600,
    prefer_jpeg: bool = False,
    trim: bool = False,
) -> str:
    """Validate, convert, optionally trim/resize, and atomically store an image.

    ``trim`` crops empty margins (logos); cover photos keep their full frame.
    Returns the stored file name.
    """
    data, ext = _normalize(data)
    if trim:
        data = trim_margins(data, ext)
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
