from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import Request, UploadFile
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, pass_context, select_autoescape
from markupsafe import Markup

from nessus_report.engine.render.covers import COVER_LIST, COVERS
from nessus_report.services.images import MAX_IMAGE_BYTES
from nessus_report.version import get_build_info
from nessus_report.web.auth import csrf_token
from nessus_report.web.i18n import js_strings, translate_message, ui_lang, ui_text

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
)


def filesize(n: int | None) -> str:
    """Human-readable byte count (1 decimal from KB up)."""
    value, units = float(n or 0), ("bytes", "KB", "MB", "GB", "TB")
    i = 0
    while value >= 1024 and i < len(units) - 1:
        value /= 1024
        i += 1
    return f"{int(value)} bytes" if i == 0 else f"{value:.1f} {units[i]}"


# Short labels for zones whose tzname() is only a numeric offset ("+07").
_ZONE_LABELS = {"Asia/Jakarta": "WIB", "Asia/Pontianak": "WIB", "Asia/Makassar": "WITA",
                "Asia/Jayapura": "WIT", "UTC": "UTC", "Etc/UTC": "UTC"}
_display_tz: ZoneInfo = ZoneInfo("UTC")


def set_display_tz(name: str) -> None:
    """Zone used by the ``localtime`` filter; raises if ``name`` is not a valid IANA zone."""
    global _display_tz
    _display_tz = ZoneInfo(name)


def localtime(value: datetime | None, fmt: str = "%d %b %Y %H:%M", label: bool = True) -> str:
    """Format a stored (UTC) timestamp in the display zone, e.g. ``10 Nov 2026 14:05 WIB``.

    Naive values are taken as UTC, which is how the database stores them.
    """
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    local = value.astimezone(_display_tz)
    text = local.strftime(fmt)
    if label:
        text += " " + (_ZONE_LABELS.get(_display_tz.key) or local.tzname() or _display_tz.key)
    return text


_env.filters["filesize"] = filesize
_env.filters["localtime"] = localtime


def _asset_version() -> str:
    """Short hash of the static files, appended to their URLs so browsers fetch new
    CSS/JS after an upgrade instead of reusing a cached copy."""
    import hashlib

    h = hashlib.sha256()
    root = Path(__file__).parent / "static"
    for f in sorted(root.rglob("*")):
        if f.is_file():
            h.update(f.relative_to(root).as_posix().encode())
            h.update(f.read_bytes())
    return h.hexdigest()[:10]


_env.globals["asset_v"] = _asset_version()
_env.globals["build_info"] = get_build_info


@pass_context
def _gettext(ctx, text: str, **values):
    """``{{ _("English text", n=3) }}`` in the page's UI language."""
    return ui_text(text, ctx.get("ui_lang", "en"), **values)


@pass_context
def _message(ctx, text) -> str:
    """Translate a message built in Python (flash, form error, status label); escaped later."""
    return translate_message(text, ctx.get("ui_lang", "en"))


_env.globals["_"] = _gettext
_env.globals["tm"] = _message
_env.globals["markup"] = Markup
_env.globals["cover_info"] = COVERS
_env.globals["cover_image_codes"] = " / ".join(c.code for c in COVER_LIST if c.uses_image)
templates = Jinja2Templates(env=_env)


def render(request: Request, name: str, status_code: int = 200, **context):
    context.setdefault("user", getattr(request.state, "user", None))
    context["csrf_token"] = csrf_token(request)
    context["flashes"] = request.session.pop("flash", [])
    context["default_password"] = bool(request.session.get("default_password"))
    lang = ui_lang(request)
    context["ui_lang"] = lang
    context.setdefault("page_lang", lang)
    context["js_strings"] = js_strings(lang)
    return templates.TemplateResponse(request, name, context, status_code=status_code)


async def read_upload(upload: UploadFile | None, limit: int = MAX_IMAGE_BYTES) -> bytes | None:
    """Bytes of an optional file field (None when no file was chosen).

    Reads at most ``limit + 1`` bytes so oversize files are detectable without loading them.
    """
    if upload is None:
        return None
    data = await upload.read(limit + 1)
    return data or None
