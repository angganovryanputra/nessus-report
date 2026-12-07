"""ASGI guard that runs before FastAPI parses a request body.

FastAPI reads the whole form body (spooling multipart files to disk) before any
dependency runs, so auth and CSRF checks come too late to stop a huge upload. This
middleware sits just inside ``SessionMiddleware`` and:

* caps the body size per path: an oversized ``Content-Length`` gets 413 before any byte
  is read; bodies without a length are counted and cut off with 413 once over the cap;
* rejects multipart bodies from callers without a logged-in session (403) without
  reading them. ``scope["session"]`` is already decoded by ``SessionMiddleware``, so this
  check is cheap; the full user check still happens in ``require_user``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MB = 1024 * 1024
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


class _TooLarge(Exception):
    pass


@dataclass
class BodyLimits:
    """Per-path body caps; the first matching rule wins, else ``default``."""

    default: int = 1 * MB
    rules: list[tuple[re.Pattern[str], int]] = field(default_factory=list)

    def add(self, path_regex: str, max_bytes: int) -> None:
        """Register a cap; later tasks call this (e.g. ``/requests`` uploads)."""
        self.rules.append((re.compile(path_regex), max_bytes))

    def for_path(self, path: str) -> int:
        for rx, cap in self.rules:
            if rx.fullmatch(path):
                return cap
        return self.default


class BodyLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        limits: BodyLimits,
        security_headers: dict[str, str] | None = None,
    ) -> None:
        self.app = app
        self.limits = limits
        self.security_headers = security_headers or {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in _SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        cap = self.limits.for_path(scope["path"])
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        length = headers.get(b"content-length")
        if length is not None:
            try:
                too_big = int(length) > cap
            except ValueError:
                too_big = True
            if too_big:
                await _too_large(scope, receive, send, self.security_headers)
                return
        ctype = headers.get(b"content-type", b"").lower()
        if ctype.startswith(b"multipart/") and "user_id" not in scope.get("session", {}):
            resp = PlainTextResponse("Sign in first.", status_code=403, headers=self.security_headers)
            await resp(scope, receive, send)
            return

        received = 0
        exceeded = False
        started = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > cap:
                    exceeded = True
                    raise _TooLarge()
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if exceeded:  # drop whatever error the app produced; we answer 413 instead
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except _TooLarge:
            pass
        except Exception:
            if not exceeded:
                raise
        if exceeded and not started:
            await _too_large(scope, receive, send, self.security_headers)


async def _too_large(
    scope: Scope,
    receive: Receive,
    send: Send,
    security_headers: dict[str, str] | None = None,
) -> None:
    resp = PlainTextResponse("The upload is too large.", status_code=413, headers=security_headers or {})
    await resp(scope, receive, send)
