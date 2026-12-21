from __future__ import annotations

import threading
import time
from collections import deque

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from nessus_report.db.models import User
from nessus_report.services.audit import record_event
from nessus_report.services.users import (
    UserError,
    authenticate,
    change_password,
    create_user,
    is_static_default_password,
    user_count,
)
from nessus_report.web.auth import current_user, flash, get_session, log_in, require_user
from nessus_report.web.templating import render

router = APIRouter()

LOGIN_FAILED = "Incorrect username or password."
_FAIL_WINDOW = 300.0
_FAIL_LIMIT = 25
_IP_FAIL_LIMIT = 50
_MAX_FAIL_BUCKETS = 2048
_FAIL_LOCK = threading.Lock()
_FAIL_LOG: dict[str, deque[float]] = {}


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _prune_dq(dq: deque[float], now: float) -> None:
    while dq and (now - dq[0]) > _FAIL_WINDOW:
        dq.popleft()


def _prune_buckets(now: float) -> None:
    if len(_FAIL_LOG) <= _MAX_FAIL_BUCKETS:
        return
    stale = [k for k, dq in _FAIL_LOG.items() if not dq or (now - dq[-1]) > _FAIL_WINDOW]
    for k in stale:
        _FAIL_LOG.pop(k, None)
    while len(_FAIL_LOG) >= _MAX_FAIL_BUCKETS:
        _FAIL_LOG.pop(next(iter(_FAIL_LOG)))


def _fail_keys(ip: str, username: str) -> tuple[str, str, str]:
    uname = (username or "").strip().lower()[:100]
    return f"pair:{ip}:{uname}", f"user:{uname}", f"ip:{ip}"


def _rate_limited(ip: str, username: str = "") -> bool:
    now = time.monotonic()
    pair_k, user_k, ip_k = _fail_keys(ip, username)
    with _FAIL_LOCK:
        for k, limit in ((pair_k, _FAIL_LIMIT), (user_k, _FAIL_LIMIT), (ip_k, _IP_FAIL_LIMIT)):
            dq = _FAIL_LOG.get(k)
            if not dq:
                continue
            _prune_dq(dq, now)
            if not dq:
                _FAIL_LOG.pop(k, None)
            elif len(dq) >= limit:
                return True
        return False


def _record_failure(ip: str, username: str = "") -> None:
    now = time.monotonic()
    with _FAIL_LOCK:
        _prune_buckets(now)
        for k in _fail_keys(ip, username):
            dq = _FAIL_LOG.setdefault(k, deque())
            _prune_dq(dq, now)
            dq.append(now)


def _clear_failures(ip: str, username: str = "") -> None:
    pair_k, user_k, _ = _fail_keys(ip, username)
    with _FAIL_LOCK:
        _FAIL_LOG.pop(pair_k, None)
        _FAIL_LOG.pop(user_k, None)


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
    record_event(
        session,
        action="auth.setup",
        actor=user,
        target_type="user",
        target_id=user.id,
        detail="Initial administrator created",
        request=request,
    )
    try:
        session.commit()
    except (IntegrityError, OperationalError):
        session.rollback()
        if user_count(session) > 0:
            raise HTTPException(status_code=404) from None
        raise
    log_in(request, user)
    return _redirect("/")


@router.get("/login")
def login_form(request: Request, session: Session = Depends(get_session)):
    if user_count(session) == 0:
        return _redirect("/setup")
    if current_user(request, session) is not None:
        return _redirect("/")
    return render(request, "login.html", username="")


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""),
          session: Session = Depends(get_session)):
    ip = _client_ip(request)
    if _rate_limited(ip, username):
        return render(
            request,
            "login.html",
            429,
            error="Too many failed sign-in attempts. Wait a few minutes and try again.",
            username=username,
        )
    user = authenticate(session, username, password)
    if user is None:
        _record_failure(ip, username)
        record_event(
            session,
            action="auth.login.failed",
            actor_username=(username or "").strip() or "unknown",
            detail="Failed sign-in attempt",
            request=request,
        )
        session.commit()
        return render(request, "login.html", 400, error=LOGIN_FAILED, username=username)
    _clear_failures(ip, username)
    record_event(session, action="auth.login.success", actor=user, request=request)
    session.commit()
    log_in(request, user)
    if is_static_default_password(password):
        # Cleared by the next log_in (password change re-logs in); shown on every page.
        request.session["default_password"] = True
    return _redirect("/")


@router.post("/logout")
def logout(request: Request, session: Session = Depends(get_session)):
    u = current_user(request, session)
    if u is not None:
        record_event(session, action="auth.logout", actor=u, request=request)
        session.commit()
    request.session.clear()
    return _redirect("/login")


@router.get("/account/password")
def account_password_form(request: Request, _: User = Depends(require_user)):
    return render(request, "account_password.html")


@router.post("/account/password")
def account_password_save(
    request: Request,
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
    user: User = Depends(require_user),
    session: Session = Depends(get_session),
):
    try:
        change_password(session, user, current_password, new_password, confirm_password)
    except UserError as e:
        session.rollback()
        return render(request, "account_password.html", 400, error=str(e))
    record_event(
        session,
        action="auth.password.change",
        actor=user,
        target_type="user",
        target_id=user.id,
        request=request,
    )
    session.commit()
    log_in(request, user)
    flash(request, "Password updated.")
    return _redirect("/account/password")
