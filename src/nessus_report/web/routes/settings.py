from __future__ import annotations

import httpx
from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from nessus_report.db.models import Setting, User
from nessus_report.engine.render.context import CONSULTANT_DEFAULT
from nessus_report.integrations.nessus import NessusAuthError, NessusError, generate_api_keys
from nessus_report.services.images import ImageError, delete_image, save_image
from nessus_report.services.nessus_conn import (
    _stored, clear_conn, conn_status, key_hint, open_client, resolve_conn, save_conn,
)
from nessus_report.services.users import UserError, create_user
from nessus_report.web.auth import flash, get_session, require_admin
from nessus_report.web.templating import read_upload, render

router = APIRouter(prefix="/settings")

# Looked up at call time so tests can replace them.
KEYGEN = generate_api_keys
CLIENT_FACTORY = open_client

BAD_URL = "Enter the Nessus address, for example https://nessus.local:8834."


def _get(session: Session, key: str):
    row = session.get(Setting, key)
    return row.value if row else None


def _set(session: Session, key: str, value) -> None:
    session.merge(Setting(key=key, value=value))


def _page(request: Request, session: Session, status_code: int = 200, **ctx):
    return render(
        request, "settings.html", status_code,
        consultant_name=_get(session, "consultant_name") or "",
        consultant_default=CONSULTANT_DEFAULT,
        consultant_logo=_get(session, "consultant_logo_path"),
        users=list(session.scalars(select(User).order_by(User.username))),
        **ctx,
    )


@router.get("")
def settings_page(request: Request, _: User = Depends(require_admin),
                  session: Session = Depends(get_session)):
    return _page(request, session)


@router.post("")
async def save_consultant(request: Request, consultant_name: str = Form(""),
                          consultant_logo: UploadFile | None = File(None),
                          remove_logo: bool = Form(False),
                          _: User = Depends(require_admin),
                          session: Session = Depends(get_session)):
    settings = request.app.state.settings
    data = await read_upload(consultant_logo)
    new_logo = None
    if data is not None:
        try:
            new_logo = save_image(settings, data)
        except ImageError as e:
            return _page(request, session, 400, error=str(e))
    old_logo = _get(session, "consultant_logo_path")
    _set(session, "consultant_name", consultant_name.strip()[:200] or None)
    if new_logo or remove_logo:
        _set(session, "consultant_logo_path", new_logo)
    session.commit()
    if (new_logo or remove_logo) and old_logo:
        delete_image(settings, old_logo)
    flash(request, "Settings saved.")
    return RedirectResponse("/settings", status_code=303)


@router.post("/users")
def add_user(request: Request, username: str = Form(""), password: str = Form(""),
             is_admin: bool = Form(False), _: User = Depends(require_admin),
             session: Session = Depends(get_session)):
    try:
        user = create_user(session, username, password, is_admin=is_admin)
    except UserError as e:
        session.rollback()
        return _page(request, session, 400, user_error=str(e))
    session.commit()
    flash(request, f"User {user.username} added.")
    return RedirectResponse("/settings", status_code=303)


@router.post("/users/{user_id}/delete")
def delete_user(request: Request, user_id: int, me: User = Depends(require_admin),
                session: Session = Depends(get_session)):
    if user_id == me.id:
        return _page(request, session, 400, user_error="You cannot delete your own account.")
    user = session.get(User, user_id)
    if user is not None:
        session.delete(user)
        session.commit()
        flash(request, f"User {user.username} deleted.")
    return RedirectResponse("/settings", status_code=303)


# --- Nessus connection ------------------------------------------------------

def _valid_url(url: str) -> bool:
    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.host)


def _nessus_page(request: Request, session: Session, status_code: int = 200, **ctx):
    settings = request.app.state.settings
    conn = resolve_conn(session, settings)
    stored = _stored(session)
    ctx.setdefault("url", conn.url if conn else (stored or {}).get("url", ""))
    ctx.setdefault("verify", conn.verify if conn else False)
    return render(
        request, "settings_nessus.html", status_code,
        status=conn_status(session, settings), key_hint=key_hint(session, settings),
        **ctx,
    )


@router.get("/nessus")
def nessus_page(request: Request, _: User = Depends(require_admin),
                session: Session = Depends(get_session)):
    return _nessus_page(request, session)


@router.post("/nessus")
def save_nessus(request: Request, url: str = Form(""), access_key: str = Form(""),
                secret_key: str = Form(""), verify_tls: bool = Form(False),
                _: User = Depends(require_admin), session: Session = Depends(get_session)):
    settings = request.app.state.settings
    status = conn_status(session, settings)
    if status == "env":
        return _nessus_page(request, session, 400, error="The connection is set in .env.")
    url, access_key, secret_key = url.strip(), access_key.strip(), secret_key.strip()
    ctx = {"url": url, "verify": verify_tls}
    if not _valid_url(url):
        return _nessus_page(request, session, 400, error=BAD_URL, **ctx)
    if not access_key and not secret_key and status == "db":
        existing = resolve_conn(session, settings)
        access_key, secret_key = existing.access_key, existing.secret_key
    if not access_key or not secret_key:
        return _nessus_page(request, session, 400,
                            error="Enter both the access key and the secret key.", **ctx)
    save_conn(session, settings, url, access_key, secret_key, verify_tls)
    session.commit()
    flash(request, "Nessus connection saved.")
    return RedirectResponse("/settings/nessus", status_code=303)


@router.post("/nessus/test")
def test_nessus(request: Request, _: User = Depends(require_admin),
                session: Session = Depends(get_session)):
    conn = resolve_conn(session, request.app.state.settings)
    if conn is None:
        return _nessus_page(request, session, 400, error="Save the connection first.")
    try:
        with CLIENT_FACTORY(conn) as client:
            count = len(client.list_scans())
    except NessusError as e:
        return _nessus_page(request, session, 400,
                            error=f"Nessus could not be reached: {e}")
    flash(request, f"Connected. {count} scans visible.")
    return RedirectResponse("/settings/nessus", status_code=303)


@router.post("/nessus/generate")
def generate_nessus(request: Request, url: str = Form(""), username: str = Form(""),
                    password: str = Form(""), verify_tls: bool = Form(False),
                    _: User = Depends(require_admin), session: Session = Depends(get_session)):
    settings = request.app.state.settings
    if conn_status(session, settings) == "env":
        return _nessus_page(request, session, 400, error="The connection is set in .env.")
    url, username = url.strip(), username.strip()
    ctx = {"url": url, "verify": verify_tls}
    if not _valid_url(url):
        return _nessus_page(request, session, 400, error=BAD_URL, **ctx)
    if not username or not password:
        return _nessus_page(request, session, 400,
                            error="Enter the Nessus username and password.", **ctx)
    try:
        access, secret = KEYGEN(url, username, password, verify_tls)
    except NessusAuthError as e:
        return _nessus_page(request, session, 400, error=str(e), **ctx)
    except NessusError as e:
        return _nessus_page(request, session, 400,
                            error=f"Nessus could not be reached: {e}", **ctx)
    save_conn(session, settings, url, access, secret, verify_tls)
    session.commit()
    flash(request, "API keys generated and saved.")
    return RedirectResponse("/settings/nessus", status_code=303)


@router.post("/nessus/remove")
def remove_nessus(request: Request, _: User = Depends(require_admin),
                  session: Session = Depends(get_session)):
    if conn_status(session, request.app.state.settings) == "env":
        return _nessus_page(request, session, 400, error="The connection is set in .env.")
    clear_conn(session)
    session.commit()
    flash(request, "Nessus keys removed.")
    return RedirectResponse("/settings/nessus", status_code=303)
