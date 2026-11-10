from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from nessus_report.db.models import Setting, User
from nessus_report.services.images import ImageError, delete_image, save_image
from nessus_report.services.users import UserError, create_user
from nessus_report.web.auth import flash, get_session, require_admin
from nessus_report.web.templating import read_upload, render

router = APIRouter(prefix="/settings")


def _get(session: Session, key: str):
    row = session.get(Setting, key)
    return row.value if row else None


def _set(session: Session, key: str, value) -> None:
    session.merge(Setting(key=key, value=value))


def _page(request: Request, session: Session, status_code: int = 200, **ctx):
    return render(
        request, "settings.html", status_code,
        consultant_name=_get(session, "consultant_name") or "",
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
