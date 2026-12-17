from __future__ import annotations

import asyncio
import os
import sqlite3
import tempfile
import threading
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, RedirectResponse, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask

from nessus_report.db.models import AuditEvent, Setting, User
from nessus_report.db.models import Request as Req
from nessus_report.engine.render.assets import default_consultant_logo_uri
from nessus_report.engine.render.context import CONSULTANT_DEFAULT
from nessus_report.integrations.nessus import NessusAuthError, NessusError, generate_api_keys
from nessus_report.services.audit import export_audit_csv, record_event
from nessus_report.services.images import ImageError, delete_image, save_image
from nessus_report.services.nessus_conn import (
    _stored,
    clear_conn,
    conn_status,
    key_hint,
    open_client,
    resolve_conn,
    save_conn,
)
from nessus_report.services.users import UserError, create_user, set_password, set_user_role
from nessus_report.web.auth import flash, get_session, log_in, require_admin
from nessus_report.web.routes.requests import clear_scans_cache
from nessus_report.web.templating import read_upload, render

router = APIRouter(prefix="/settings")
_BACKUP_LOCK = threading.Lock()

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
        # What the reports print when no logo is uploaded, so the admin is not guessing.
        consultant_logo_default=default_consultant_logo_uri(
            _get(session, "consultant_name") or CONSULTANT_DEFAULT),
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
                          me: User = Depends(require_admin),
                          session: Session = Depends(get_session)):
    settings = request.app.state.settings
    data = await read_upload(consultant_logo)
    new_logo = None
    if data is not None:
        try:
            new_logo = await asyncio.to_thread(save_image, settings, data, max_dim=800, trim=True)
        except ImageError as e:
            return _page(request, session, 400, error=str(e))
    old_logo = _get(session, "consultant_logo_path")
    _set(session, "consultant_name", consultant_name.strip()[:200] or None)
    if new_logo or remove_logo:
        _set(session, "consultant_logo_path", new_logo)
    stale_rollups = [
        p for p in session.scalars(select(Req.rollup_pdf_path).where(Req.rollup_pdf_path.is_not(None))).all() if p
    ]
    if stale_rollups:
        session.execute(update(Req).values(rollup_pdf_path=None))
    record_event(
        session,
        action="settings.consultant.save",
        actor=me,
        detail=f"name={consultant_name.strip()[:80] or 'default'}",
        request=request,
    )
    session.commit()
    for rp in stale_rollups:
        _unlink_quietly(Path(rp))
    if (new_logo or remove_logo) and old_logo:
        delete_image(settings, old_logo)
    flash(request, "Settings saved.")
    return RedirectResponse("/settings", status_code=303)


@router.post("/users")
def add_user(request: Request, username: str = Form(""), password: str = Form(""),
             role: str | None = Form(None), is_admin: bool = Form(False),
             me: User = Depends(require_admin), session: Session = Depends(get_session)):
    try:
        user = create_user(session, username, password, is_admin=is_admin, role=role)
    except UserError as e:
        session.rollback()
        return _page(request, session, 400, user_error=str(e))
    record_event(
        session,
        action="user.create",
        actor=me,
        target_type="user",
        target_id=user.id,
        detail=f"username={user.username}, role={user.effective_role}",
        request=request,
    )
    session.commit()
    flash(request, f"User {user.username} ({user.effective_role}) added.")
    return RedirectResponse("/settings", status_code=303)


@router.post("/users/{user_id}/role")
def update_user_role(request: Request, user_id: int, role: str = Form(""),
                     me: User = Depends(require_admin), session: Session = Depends(get_session)):
    if user_id == me.id:
        return _page(request, session, 400, user_error="You cannot change your own role.")
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404)
    try:
        set_user_role(session, user, role)
    except UserError as e:
        session.rollback()
        return _page(request, session, 400, user_error=str(e))
    record_event(
        session,
        action="user.role.change",
        actor=me,
        target_type="user",
        target_id=user.id,
        detail=f"username={user.username}, role={user.effective_role}",
        request=request,
    )
    session.commit()
    flash(request, f"Role updated for {user.username} ({user.effective_role}).")
    return RedirectResponse("/settings", status_code=303)


@router.post("/users/{user_id}/delete")
def delete_user(request: Request, user_id: int, me: User = Depends(require_admin),
                session: Session = Depends(get_session)):
    if user_id == me.id:
        return _page(request, session, 400, user_error="You cannot delete your own account.")
    user = session.get(User, user_id)
    if user is not None:
        uname = user.username
        session.delete(user)
        record_event(
            session,
            action="user.delete",
            actor=me,
            target_type="user",
            target_id=user_id,
            detail=f"username={uname}",
            request=request,
        )
        session.commit()
        flash(request, f"User {uname} deleted.")
    return RedirectResponse("/settings", status_code=303)


@router.post("/users/{user_id}/password")
def reset_user_password(request: Request, user_id: int, new_password: str = Form(""),
                        me: User = Depends(require_admin), session: Session = Depends(get_session)):
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404)
    try:
        set_password(session, user, new_password)
    except UserError as e:
        session.rollback()
        return _page(request, session, 400, user_error=str(e))
    record_event(
        session,
        action="user.password.reset",
        actor=me,
        target_type="user",
        target_id=user.id,
        detail=f"username={user.username}",
        request=request,
    )
    session.commit()
    if user.id == me.id:
        log_in(request, user)
    flash(request, f"Password reset for {user.username}.")
    return RedirectResponse("/settings", status_code=303)


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


@router.get("/backup")
def download_backup(request: Request, me: User = Depends(require_admin),
                    session: Session = Depends(get_session)):
    settings = request.app.state.settings
    db_path = Path(settings.data_dir) / "app.db"
    if not db_path.is_file():
        raise HTTPException(status_code=404, detail="Database file not found.")
    tmp_root = Path(settings.data_dir) / "tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    zip_path = tmp_root / f"backup-{uuid.uuid4().hex}.zip"
    with _BACKUP_LOCK:
        try:
            with tempfile.TemporaryDirectory(dir=tmp_root) as tmp_dir:
                snap_path = Path(tmp_dir) / "app.db"
                src = sqlite3.connect(str(db_path), timeout=30.0)
                dst = sqlite3.connect(str(snap_path), timeout=30.0)
                try:
                    src.backup(dst, pages=500)
                    row = dst.execute("PRAGMA quick_check").fetchone()
                    if not row or row[0] != "ok":
                        raise HTTPException(status_code=500, detail="Database snapshot failed integrity check.")
                finally:
                    dst.close()
                    src.close()
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.write(snap_path, arcname="app.db")
                    assets_dir = Path(settings.data_dir) / "assets"
                    if assets_dir.is_dir():
                        for p in sorted(assets_dir.iterdir()):
                            if p.is_file() and not p.is_symlink() and not p.name.endswith(".tmp"):
                                zf.write(p, arcname=f"assets/{p.name}")
        except BaseException:
            _unlink_quietly(zip_path)
            raise
    record_event(session, action="backup.download", actor=me, request=request)
    session.commit()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    return FileResponse(
        zip_path,
        media_type="application/zip",
        filename=f"nessus-report-backup-{ts}.zip",
        background=BackgroundTask(_unlink_quietly, zip_path),
    )


def _audit_query(session: Session, actor: str, action: str):
    q = select(AuditEvent).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
    if actor:
        q = q.where(AuditEvent.actor_username.ilike(f"%{actor}%"))
    if action:
        q = q.where(AuditEvent.action.ilike(f"%{action}%"))
    return q


@router.get("/audit")
def audit_log_page(
    request: Request,
    actor: str = "",
    action: str = "",
    page: int = 1,
    _: User = Depends(require_admin),
    session: Session = Depends(get_session),
):
    actor_clean = actor.strip()[:100]
    action_clean = action.strip()[:64]
    page_num = max(1, page)
    per_page = 50
    rows = list(
        session.scalars(
            _audit_query(session, actor_clean, action_clean)
            .offset((page_num - 1) * per_page)
            .limit(per_page + 1)
        )
    )
    has_next = len(rows) > per_page
    return render(
        request,
        "audit.html",
        events=rows[:per_page],
        flt={"actor": actor_clean, "action": action_clean},
        page=page_num,
        has_prev=page_num > 1,
        has_next=has_next,
    )


@router.get("/audit.csv")
def audit_log_csv(
    actor: str = "",
    action: str = "",
    _: User = Depends(require_admin),
    session: Session = Depends(get_session),
):
    rows = list(
        session.scalars(
            _audit_query(session, actor.strip()[:100], action.strip()[:64]).limit(5000)
        )
    )
    return Response(
        export_audit_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="audit-log.csv"'},
    )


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
                me: User = Depends(require_admin), session: Session = Depends(get_session)):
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
    record_event(session, action="settings.nessus.save", actor=me, detail=f"url={url}", request=request)
    session.commit()
    clear_scans_cache()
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
                    me: User = Depends(require_admin), session: Session = Depends(get_session)):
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
    record_event(session, action="settings.nessus.generate", actor=me, detail=f"url={url}", request=request)
    session.commit()
    clear_scans_cache()
    flash(request, "API keys generated and saved.")
    return RedirectResponse("/settings/nessus", status_code=303)


@router.post("/nessus/remove")
def remove_nessus(request: Request, me: User = Depends(require_admin),
                  session: Session = Depends(get_session)):
    if conn_status(session, request.app.state.settings) == "env":
        return _nessus_page(request, session, 400, error="The connection is set in .env.")
    clear_conn(session)
    record_event(session, action="settings.nessus.remove", actor=me, request=request)
    session.commit()
    clear_scans_cache()
    flash(request, "Nessus keys removed.")
    return RedirectResponse("/settings/nessus", status_code=303)
