"""FastAPI application: lifespan (DB, workers, watcher, janitor), middleware, routers."""
from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import sessionmaker
from starlette.middleware.sessions import SessionMiddleware

from nessus_report.config import Settings, get_settings
from nessus_report.db.session import init_db, make_engine
from nessus_report.integrations.watcher import watch_once
from nessus_report.services.ingest import recover_interrupted_imports
from nessus_report.services.nessus_conn import open_client, resolve_conn
from nessus_report.services.storage import janitor, remove_orphaned_parts
from nessus_report.web.auth import LoginRequired, csrf_protect
from nessus_report.web.limits import MB, BodyLimitMiddleware, BodyLimits
from nessus_report.web.routes import auth, clients, help, inventory, requests, storage
from nessus_report.web.routes import settings as settings_routes
from nessus_report.web.templating import set_display_tz
from nessus_report.worker import queue
from nessus_report.worker.runner import WorkerPool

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


def _watch_tick(settings: Settings, factory: sessionmaker) -> None:
    with factory() as session:
        conn = resolve_conn(session, settings)
        if conn is None:
            return
        with open_client(conn) as client:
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
        n = remove_orphaned_parts(settings)
        if n:
            log.warning("removed %d orphaned partial upload(s)", n)
        app.state.worker_pool = None
        app.state.background_tasks = []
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
                        _every(WATCH_INTERVAL, "watcher", _watch_tick, settings, factory))]
                app.state.background_tasks = tasks
            yield
        finally:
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

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in _SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    # Body caps (POST bodies are parsed before auth/CSRF dependencies run).
    limits = BodyLimits(default=1 * MB)
    limits.add(requests.UPLOAD_PATHS, settings.max_upload_mb * MB)  # .nessus uploads only
    limits.add(r"/clients(/\d+)?", 12 * MB)  # logo + cover image, 5 MB each
    limits.add(r"/clients/\d+/inventory/import", 6 * MB)
    limits.add(r"/settings", 6 * MB)
    app.state.body_limits = limits
    app.add_middleware(BodyLimitMiddleware, limits=limits)

    # Added last so it wraps everything: the session is available to all handlers and is
    # already decoded when BodyLimitMiddleware looks for a logged-in user.
    app.add_middleware(
        SessionMiddleware, secret_key=settings.secret_key, session_cookie="nr_session",
        max_age=SESSION_MAX_AGE, same_site="strict", https_only=settings.session_https_only,
    )

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return RedirectResponse("/login", status_code=303)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    for r in (auth.router, settings_routes.router, clients.router, inventory.router,
              requests.router, storage.router, help.router):
        app.include_router(r)
    return app


def app_factory() -> FastAPI:
    """Entry point for ``uvicorn nessus_report.web.app:app_factory --factory``."""
    return create_app(get_settings())
