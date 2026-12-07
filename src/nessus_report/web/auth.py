"""Request-scoped helpers: DB session, current user, CSRF, flash messages."""
from __future__ import annotations

import hashlib
import secrets
from collections.abc import Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from nessus_report.db.models import User

CSRF_FIELD = "csrf_token"
CSRF_HEADER = "x-csrf-token"


class LoginRequired(Exception):
    """Raised by ``require_user``; the app turns it into a redirect to /login."""


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as session:
        yield session


def _auth_tag(user: User) -> str:
    """Binds a session to this account's current password hash and role.

    SQLite can reuse a deleted user's id, and a password or role change should end old
    sessions; in all three cases the tag no longer matches.
    """
    return hashlib.sha256(
        f"{user.id}:{user.username}:{user.effective_role}:{user.password_hash}".encode()
    ).hexdigest()


def current_user(request: Request, session: Session) -> User | None:
    uid = request.session.get("user_id")
    if not isinstance(uid, int):
        return None
    user = session.get(User, uid)
    tag = request.session.get("auth")
    if user is None or not isinstance(tag, str) or not secrets.compare_digest(
            tag.encode(), _auth_tag(user).encode()):
        request.session.clear()  # deleted or replaced account: drop the stale session
        return None
    return user


def require_user(request: Request, session: Session = Depends(get_session)) -> User:
    user = current_user(request, session)
    if user is None:
        raise LoginRequired()
    request.state.user = user
    return user


def require_operator(user: User = Depends(require_user)) -> User:
    if not user.can_edit:
        raise HTTPException(status_code=403, detail="Viewers have read-only access.")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can do this.")
    return user


def log_in(request: Request, user: User) -> None:
    """Start a fresh session for ``user`` (new CSRF token, nothing carried over)."""
    request.session.clear()
    request.session["user_id"] = user.id
    request.session["auth"] = _auth_tag(user)
    request.session[CSRF_FIELD] = secrets.token_urlsafe(32)


def csrf_token(request: Request) -> str:
    token = request.session.get(CSRF_FIELD)
    if not token:
        token = secrets.token_urlsafe(32)
        request.session[CSRF_FIELD] = token
    return token


DEFAULT_MAX_FIELDS = 1000


def form_max_fields(request: Request) -> int:
    """Field cap for parsing this request's form.

    Starlette's default is 1000. Routes whose forms grow with data (the host review table)
    register a sizing callable as ``app.state.form_max_fields``. It only matters for routes
    that declare no ``Form`` parameters; for routes that do, FastAPI parses the body itself
    with the default cap before any dependency runs.
    """
    fn = getattr(request.app.state, "form_max_fields", None)
    return fn(request) if fn is not None else DEFAULT_MAX_FIELDS


async def csrf_protect(request: Request) -> None:
    """App-wide dependency: every unsafe request must echo the session's CSRF token."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = request.session.get(CSRF_FIELD)
    sent = request.headers.get(CSRF_HEADER)
    if sent is None:
        ctype = request.headers.get("content-type", "")
        if ctype.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            form = await request.form(max_fields=form_max_fields(request))
            sent = form.get(CSRF_FIELD)  # cached; handlers reuse it
    if not expected or not isinstance(sent, str) or not secrets.compare_digest(sent.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Your session expired. Reload the page and try again.")


def flash(request: Request, message: str) -> None:
    request.session.setdefault("flash", [])
    request.session["flash"] = [*request.session["flash"], message]
