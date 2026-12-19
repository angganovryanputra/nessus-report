"""In-app Help page (Indonesian / English), no JavaScript: the language is a query param."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from nessus_report.db.models import User
from nessus_report.web.auth import require_user
from nessus_report.web.i18n import COOKIE, UI_LANGS, safe_next, ui_lang
from nessus_report.web.templating import render

router = APIRouter()

LANGS = ("id", "en")


@router.get("/help")
def help_page(request: Request, lang: str = "", _: User = Depends(require_user)):
    # The header language switch decides; ?lang= still works for direct links.
    lang = lang if lang in LANGS else ui_lang(request)
    return render(request, f"help_{lang}.html", page_lang=lang)


@router.get("/ui-lang/{code}")
def switch_ui_lang(code: str, next: str = "/"):  # noqa: A002 - query parameter name
    """Header language switch for the web UI. Open to everyone, the sign-in page included."""
    resp = RedirectResponse(safe_next(next), status_code=303)
    if code in UI_LANGS:
        resp.set_cookie(COOKIE, code, max_age=365 * 24 * 3600, samesite="lax", httponly=True)
    return resp
