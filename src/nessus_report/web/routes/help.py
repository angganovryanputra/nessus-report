"""In-app Help page (Indonesian / English), no JavaScript: the language is a query param."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from nessus_report.db.models import User
from nessus_report.web.auth import require_user
from nessus_report.web.templating import render

router = APIRouter()

LANGS = ("id", "en")


@router.get("/help")
def help_page(request: Request, lang: str = "id", _: User = Depends(require_user)):
    lang = lang if lang in LANGS else "id"
    return render(request, f"help_{lang}.html", page_lang=lang)
