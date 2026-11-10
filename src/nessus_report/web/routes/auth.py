from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from nessus_report.services.users import UserError, authenticate, create_user, user_count
from nessus_report.web.auth import current_user, get_session, log_in
from nessus_report.web.templating import render

router = APIRouter()

LOGIN_FAILED = "Incorrect username or password."


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _require_no_users(session: Session) -> None:
    if user_count(session) > 0:
        raise HTTPException(status_code=404)


@router.get("/setup")
def setup_form(request: Request, session: Session = Depends(get_session)):
    _require_no_users(session)
    return render(request, "setup.html", username="")


@router.post("/setup")
def setup(request: Request, username: str = Form(""), password: str = Form(""),
          confirm: str = Form(""), session: Session = Depends(get_session)):
    _require_no_users(session)
    try:
        if password != confirm:
            raise UserError("The passwords do not match.")
        user = create_user(session, username, password, is_admin=True)
    except UserError as e:
        session.rollback()
        return render(request, "setup.html", 400, error=str(e), username=username)
    # Close the race between two setup submissions: our INSERT holds SQLite's write lock,
    # so a second setup blocks until we commit and then sees two users here.
    if user_count(session) != 1:
        session.rollback()
        raise HTTPException(status_code=404)
    session.commit()
    log_in(request, user)
    return _redirect("/clients")


@router.get("/login")
def login_form(request: Request, session: Session = Depends(get_session)):
    if user_count(session) == 0:
        return _redirect("/setup")
    if current_user(request, session) is not None:
        return _redirect("/clients")
    return render(request, "login.html", username="")


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""),
          session: Session = Depends(get_session)):
    user = authenticate(session, username, password)
    if user is None:
        return render(request, "login.html", 400, error=LOGIN_FAILED, username=username)
    log_in(request, user)
    return _redirect("/clients")


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return _redirect("/login")
