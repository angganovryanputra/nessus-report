"""FastAPI application: lifespan (DB, workers, watcher, janitor), middleware, routers."""
from __future__ import annotations

import asyncio
import logging
import mimetypes
import os
import re
import threading
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, text
from sqlalchemy.orm import sessionmaker
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from nessus_report.config import Settings, get_settings
from nessus_report.db.models import Request as Req
from nessus_report.db.session import init_db, make_engine
from nessus_report.integrations.watcher import watch_once
from nessus_report.logging_cfg import configure_logging, request_id_var
from nessus_report.services.ingest import recover_interrupted_imports
from nessus_report.services.nessus_conn import open_client, resolve_conn
from nessus_report.services.storage import janitor, remove_orphaned_parts
from nessus_report.services.users import ensure_seed_users
from nessus_report.version import get_build_info
from nessus_report.web.auth import LoginRequired, csrf_protect
from nessus_report.web.limits import MB, BodyLimitMiddleware, BodyLimits
from nessus_report.web.routes import auth, clients, help, inventory, requests, storage
from nessus_report.web.routes import settings as settings_routes
from nessus_report.web.templating import render, set_display_tz
from nessus_report.worker import queue
from nessus_report.worker.runner import WorkerPool

# Self-hosted UI fonts (static/fonts); some platforms lack this mapping.
mimetypes.add_type("font/woff2", ".woff2")

log = logging.getLogger(__name__)

WATCH_INTERVAL = 60.0
JANITOR_INTERVAL = 3600.0
STALE_SWEEP_INTERVAL = 300.0  # reports `running` > queue.STALE_RUNNING_AFTER are requeued
SESSION_MAX_AGE = 12 * 3600
MIN_SECRET_KEY = 32

_SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}
_HTTP_TITLES = {
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    409: "Conflict",
    413: "Payload Too Large",
    429: "Too Many Requests",
    500: "Internal Server Error",
}


class _SelectiveGZipMiddleware:
    """Apply GZip only to compressible text/JSON responses; skip PDFs, ZIPs, XLSX, and images."""

    def __init__(self, app: ASGIApp, minimum_size: int = 1000) -> None:
        self.app = app
        self.gzip = GZipMiddleware(app, minimum_size=minimum_size)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if (
            path.endswith(("/download", "/zip", "/executive-pdf", "/export.xlsx", "/backup"))
            or path.startswith("/assets/")
        ):
            await self.app(scope, receive, send)
            return
        await self.gzip(scope, receive, send)


async def _every(interval: float, name: str, fn, *args) -> None:
    """Run the blocking ``fn`` in a thread now and then every ``interval`` seconds."""
    while True:
        try:
            await asyncio.to_thread(fn, *args)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - a failed tick must not end the loop
            log.exception("%s failed", name)
        await asyncio.sleep(interval)


def _watch_tick(
    settings: Settings,
    factory: sessionmaker,
    stop_event: threading.Event | None = None,
) -> None:
    with factory() as session:
        conn = resolve_conn(session, settings)
        if conn is None:
            return
        has_waiting = session.scalar(
            select(Req.id)
            .where(Req.status == "waiting_scan", Req.nessus_scan_id.is_not(None))
            .limit(1)
        )
        if has_waiting is None:
            watch_once(session, settings, None)
            return
        max_bytes = settings.max_upload_mb * 1024 * 1024
        with open_client(conn, max_bytes=max_bytes, stop_event=stop_event) as client:
            watch_once(session, settings, client)


def _janitor_tick(settings: Settings, factory: sessionmaker) -> None:
    with factory() as session:
        janitor(session, settings, datetime.now(timezone.utc))


def _stale_tick(factory: sessionmaker) -> None:
    with factory() as session:
        n = queue.requeue_stuck(session)
        if n:
            log.warning("requeued %d report(s) stuck in running", n)


def check_data_dir(data_dir: Path) -> None:
    """Create DATA_DIR (and its tmp/) and prove it is writable, or fail with the fix."""
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        # TMPDIR points here in the container, so large multipart uploads spool on /data.
        (data_dir / "tmp").mkdir(exist_ok=True)
        probe = data_dir / ".write-test"
        probe.write_bytes(b"")
        probe.unlink()
    except PermissionError as e:
        uid = getattr(os, "getuid", lambda: "?")()
        raise RuntimeError(
            f"DATA_DIR {data_dir} is not writable by this process (uid {uid}). With Docker "
            "Compose, recreate the container so the entrypoint can fix ownership, or run "
            "`sudo chown -R 1001:1001 data` on the host."
        ) from e


def create_app(settings: Settings | None = None, start_background: bool = True) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_format)
    if len(settings.secret_key or "") < MIN_SECRET_KEY:
        raise ValueError(
            f"SECRET_KEY must be at least {MIN_SECRET_KEY} characters; generate one with "
            "`python -c \"import secrets; print(secrets.token_urlsafe(48))\"`."
        )

    try:
        set_display_tz(settings.display_tz)
    except (ValueError, KeyError) as e:  # ZoneInfoNotFoundError is a KeyError
        raise ValueError(f"DISPLAY_TZ {settings.display_tz!r} is not a valid IANA time zone "
                         "(e.g. Asia/Jakarta, UTC).") from e

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        check_data_dir(Path(settings.data_dir))
        engine = make_engine(Path(settings.data_dir) / "app.db")
        init_db(engine)
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        app.state.session_factory = factory
        with factory() as session:
            n = recover_interrupted_imports(session)
            if n:
                log.warning("recovered %d interrupted import(s)", n)
            seeded = ensure_seed_users(session, settings)
            if seeded:
                log.info("seeded default user(s): %s", ", ".join(seeded))
        n = remove_orphaned_parts(settings)
        if n:
            log.warning("removed %d orphaned partial upload(s)", n)
        app.state.worker_pool = None
        app.state.background_tasks = []
        stop_event = threading.Event()
        try:
            if start_background:
                pool = WorkerPool(settings, factory)
                await pool.start()  # also requeues reports left `running`
                app.state.worker_pool = pool
                tasks = [asyncio.create_task(
                    _every(JANITOR_INTERVAL, "janitor", _janitor_tick, settings, factory)),
                    asyncio.create_task(
                        _every(STALE_SWEEP_INTERVAL, "stale sweep", _stale_tick, factory)),
                    asyncio.create_task(
                        _every(WATCH_INTERVAL, "watcher", _watch_tick, settings, factory, stop_event))]
                app.state.background_tasks = tasks
            yield
        finally:
            stop_event.set()
            for t in app.state.background_tasks:
                t.cancel()
            await asyncio.gather(*app.state.background_tasks, return_exceptions=True)
            if app.state.worker_pool is not None:
                await app.state.worker_pool.stop()
            engine.dispose()

    app = FastAPI(title="Nessus report generator", lifespan=lifespan, docs_url=None,
                  redoc_url=None, openapi_url=None, dependencies=[Depends(csrf_protect)])
    app.state.settings = settings
    app.state.form_max_fields = requests.form_max_fields  # host table grows with the scan

    _SAFE_REQ_ID = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        incoming_id = (request.headers.get("x-request-id") or "").strip()
        rid = incoming_id if _SAFE_REQ_ID.match(incoming_id) else uuid.uuid4().hex[:12]
        tok = request_id_var.set(rid)
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(tok)
        response.headers.setdefault("X-Request-ID", rid)
        for k, v in _SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if settings.session_https_only:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store, private")
        return response

    # Body caps (POST bodies are parsed before auth/CSRF dependencies run).
    limits = BodyLimits(default=1 * MB)
    limits.add(requests.UPLOAD_PATHS, settings.max_upload_mb * MB)  # .nessus uploads only
    limits.add(r"/clients(/\d+)?", 12 * MB)  # logo + cover image, 5 MB each
    limits.add(r"/clients/\d+/inventory/import", 6 * MB)
    limits.add(r"/settings", 6 * MB)
    app.state.body_limits = limits
    sec_hdrs = dict(_SECURITY_HEADERS)
    if settings.session_https_only:
        sec_hdrs["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    app.add_middleware(BodyLimitMiddleware, limits=limits, security_headers=sec_hdrs)
    app.add_middleware(_SelectiveGZipMiddleware, minimum_size=1000)

    # Added last so it wraps everything: the session is available to all handlers and is
    # already decoded when BodyLimitMiddleware looks for a logged-in user.
    app.add_middleware(
        SessionMiddleware, secret_key=settings.secret_key, session_cookie="nr_session",
        max_age=SESSION_MAX_AGE, same_site="strict", https_only=settings.session_https_only,
    )

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException):
        accept = request.headers.get("accept", "")
        path = request.url.path
        if (
            path.endswith(("/status", "/history"))
            or ("application/json" in accept and "text/html" not in accept)
            or "session" not in request.scope
        ):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        title = _HTTP_TITLES.get(exc.status_code, "Error")
        detail = exc.detail if isinstance(exc.detail, str) else title
        resp = render(
            request,
            "error.html",
            status_code=exc.status_code,
            code=exc.status_code,
            title=title,
            detail=detail,
        )
        if exc.headers:
            for k, v in exc.headers.items():
                resp.headers[k] = v
        return resp

    @app.get("/healthz")
    async def healthz():
        info = get_build_info()
        return {"status": "ok", "version": info.version, "commit": info.commit}

    @app.get("/readyz")
    async def readyz(request: Request):
        checks = {"db": "ok", "storage": "ok", "workers": "ok"}
        degraded = False
        try:
            def _db_check():
                with request.app.state.session_factory() as s:
                    s.execute(text("SELECT 1")).scalar()

            await asyncio.to_thread(_db_check)
        except Exception:  # noqa: BLE001
            checks["db"] = "error"
            degraded = True

        try:
            probe = Path(settings.data_dir) / "tmp" / f".ready-{uuid.uuid4().hex}"
            probe.parent.mkdir(parents=True, exist_ok=True)
            probe.write_bytes(b"ok")
            probe.unlink(missing_ok=True)
        except (OSError, ValueError):
            checks["storage"] = "error"
            degraded = True

        pool = getattr(request.app.state, "worker_pool", None)
        if pool is not None:
            if getattr(pool, "_stopping", False) or any(t.done() for t in getattr(pool, "_tasks", [])):
                checks["workers"] = "degraded"
                degraded = True
        elif start_background:
            checks["workers"] = "stopped"
            degraded = True
        else:
            checks["workers"] = "disabled"

        status_code = 503 if degraded else 200
        return JSONResponse({"status": "degraded" if degraded else "ready", **checks}, status_code=status_code)

    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    for r in (auth.router, settings_routes.router, clients.router, inventory.router,
              requests.router, storage.router, help.router):
        app.include_router(r)
    return app


def app_factory() -> FastAPI:
    """Entry point for ``uvicorn nessus_report.web.app:app_factory --factory``."""
    return create_app(get_settings())
