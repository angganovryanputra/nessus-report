from __future__ import annotations

from pathlib import Path

from fastapi import Request, UploadFile
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape

from nessus_report.services.images import MAX_IMAGE_BYTES
from nessus_report.web.auth import csrf_token

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
)
templates = Jinja2Templates(env=_env)


def render(request: Request, name: str, status_code: int = 200, **context):
    context.setdefault("user", getattr(request.state, "user", None))
    context["csrf_token"] = csrf_token(request)
    context["flashes"] = request.session.pop("flash", [])
    return templates.TemplateResponse(request, name, context, status_code=status_code)


async def read_upload(upload: UploadFile | None, limit: int = MAX_IMAGE_BYTES) -> bytes | None:
    """Bytes of an optional file field (None when no file was chosen).

    Reads at most ``limit + 1`` bytes so oversize files are detectable without loading them.
    """
    if upload is None:
        return None
    data = await upload.read(limit + 1)
    return data or None
