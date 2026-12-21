"""Local user accounts with argon2 password hashes."""
from __future__ import annotations

import threading

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from nessus_report.config import Settings
from nessus_report.db.models import User

MIN_PASSWORD = 10
MAX_PASSWORD = 128
VALID_ROLES = ("admin", "operator", "viewer")
# Seed passwords docker-compose.yml falls back to when .env leaves them empty, so a fresh
# container can be signed into straight away. Anyone signing in with one is reminded to
# change it (see web/routes/auth.py); seeding still only happens while no user exists.
STATIC_DEFAULT_PASSWORDS = {"admin": "NessusAdmin#2026", "operator": "NessusOperator#2026"}


def is_static_default_password(password: str) -> bool:
    return password in STATIC_DEFAULT_PASSWORDS.values()
_hasher = PasswordHasher()
# Static precomputed Argon2id hash so module import allocates zero Argon2 memory.
_DUMMY_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$0MfhuMnwMaCk3zy5gINRwg$"
    "G7iByKdWnt07cM7XPJcxm4y9UlhyHEVHkTLSuCowjCI"
)
# Bound concurrent Argon2id verifications (64 MiB each -> <= 128 MiB cap).
_AUTH_SEM = threading.BoundedSemaphore(2)


class UserError(ValueError):
    """Invalid user input; the message is safe to show."""


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def _validate_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD:
        raise UserError(f"Passwords must be at least {MIN_PASSWORD} characters.")
    if len(password or "") > MAX_PASSWORD:
        raise UserError(f"Passwords must be at most {MAX_PASSWORD} characters.")


def _resolve_role(is_admin: bool = False, role: str | None = None) -> tuple[str, bool]:
    if role is None:
        resolved = "admin" if is_admin else "operator"
    else:
        resolved = role.strip().lower()
        if resolved not in VALID_ROLES:
            raise UserError(f"Invalid role {role!r}; choose admin, operator, or viewer.")
    return resolved, (resolved == "admin")


def user_count(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(User)) or 0


def create_user(
    session: Session,
    username: str,
    password: str,
    is_admin: bool = False,
    role: str | None = None,
) -> User:
    username = (username or "").strip()
    if not username or len(username) > 100:
        raise UserError("Enter a username of up to 100 characters.")
    _validate_password(password)
    resolved_role, admin_flag = _resolve_role(is_admin=is_admin, role=role)
    if session.scalar(select(User.id).where(User.username == username)) is not None:
        raise UserError("That username is already taken.")
    user = User(
        username=username,
        password_hash=hash_password(password),
        is_admin=admin_flag,
        role=resolved_role,
    )
    session.add(user)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise UserError("That username is already taken.") from None
    return user


def set_user_role(session: Session, user: User, role: str) -> None:
    """Update a user's 3-tier role, ensuring at least one admin remains."""
    resolved, admin_flag = _resolve_role(role=role)
    if user.is_admin and not admin_flag:
        admins = session.scalar(
            select(func.count()).select_from(User).where(User.is_admin.is_(True))
        ) or 0
        if admins <= 1:
            raise UserError("At least one administrator account must remain.")
    user.role = resolved
    user.is_admin = admin_flag
    session.flush()


def authenticate(session: Session, username: str, password: str) -> User | None:
    if len(password or "") > MAX_PASSWORD:
        return None
    user = session.scalar(select(User).where(User.username == (username or "").strip()))
    rehash_pwd: str | None = None
    with _AUTH_SEM:
        try:
            _hasher.verify(user.password_hash if user else _DUMMY_HASH, password or "")
        except (VerificationError, InvalidHashError):
            return None
        if user is not None and _hasher.check_needs_rehash(user.password_hash):
            rehash_pwd = hash_password(password)
    if user is None:
        return None
    if rehash_pwd is not None:
        user.password_hash = rehash_pwd
        session.commit()
    return user


def set_password(session: Session, user: User, new_password: str) -> None:
    """Validate and update a user's password hash (caller commits)."""
    _validate_password(new_password)
    user.password_hash = hash_password(new_password)
    session.flush()


def change_password(
    session: Session,
    user: User,
    current_password: str,
    new_password: str,
    confirm_password: str,
) -> None:
    """Verify current password, validate confirmation/length, and rotate password hash."""
    if len(current_password or "") > MAX_PASSWORD:
        raise UserError("Current password is incorrect.")
    with _AUTH_SEM:
        try:
            _hasher.verify(user.password_hash, current_password or "")
        except (VerificationError, InvalidHashError):
            raise UserError("Current password is incorrect.") from None
    if new_password != confirm_password:
        raise UserError("The new passwords do not match.")
    set_password(session, user, new_password)


def ensure_seed_users(session: Session, settings: Settings) -> list[str]:
    """Bootstrap configured static accounts ONLY when the user table is empty.

    Once any user exists, deleted or rotated accounts are never resurrected on restart.
    """
    if user_count(session) > 0:
        return []
    specs = [
        (settings.default_admin_user, settings.default_admin_password, "admin"),
        (settings.default_operator_user, settings.default_operator_password, "operator"),
        (settings.default_viewer_user, settings.default_viewer_password, "viewer"),
    ]
    created: list[str] = []
    for raw_user, raw_pass, role in specs:
        username = (raw_user or "").strip()
        if not username or not raw_pass:
            continue
        if session.scalar(select(User.id).where(User.username == username)) is not None:
            continue
        create_user(session, username, raw_pass, role=role)
        created.append(username)
    if created:
        session.commit()
    return created
