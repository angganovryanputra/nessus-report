"""Local user accounts with argon2 password hashes."""
from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from nessus_report.db.models import User

MIN_PASSWORD = 10
_hasher = PasswordHasher()
# Verified against when the username does not exist, so both failures cost the same.
_DUMMY_HASH = _hasher.hash("dummy password for timing")


class UserError(ValueError):
    """Invalid user input; the message is safe to show."""


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def user_count(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(User)) or 0


def create_user(session: Session, username: str, password: str, is_admin: bool = False) -> User:
    username = (username or "").strip()
    if not username or len(username) > 100:
        raise UserError("Enter a username of up to 100 characters.")
    if len(password or "") < MIN_PASSWORD:
        raise UserError(f"Passwords must be at least {MIN_PASSWORD} characters.")
    if session.scalar(select(User.id).where(User.username == username)) is not None:
        raise UserError("That username is already taken.")
    user = User(username=username, password_hash=hash_password(password), is_admin=is_admin)
    session.add(user)
    session.flush()
    return user


def authenticate(session: Session, username: str, password: str) -> User | None:
    user = session.scalar(select(User).where(User.username == (username or "").strip()))
    try:
        _hasher.verify(user.password_hash if user else _DUMMY_HASH, password or "")
    except (VerificationError, InvalidHashError):
        return None
    if user is None:
        return None
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        session.commit()
    return user
