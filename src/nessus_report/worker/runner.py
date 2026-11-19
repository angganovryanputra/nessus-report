from __future__ import annotations

import asyncio
import logging
from typing import Callable

from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from nessus_report.config import Settings
from nessus_report.db.models import Host, Report, Request
from nessus_report.engine.render.html import render_report_html
from nessus_report.engine.render.pdf import PdfRenderer
from nessus_report.services import generate
from nessus_report.worker import queue

log = logging.getLogger(__name__)

# Pauses between the attempts of a result write that hit "database is locked":
# five attempts over about ten seconds (plus SQLite's own busy timeout per attempt).
LOCK_RETRY_DELAYS = (0.5, 1.5, 3.0, 5.0)


def _is_locked(exc: BaseException) -> bool:
    return isinstance(exc, OperationalError) and "database is locked" in str(exc).lower()


def _error_text(exc: BaseException) -> str:
    if isinstance(exc, generate.ReportValidationError):
        return str(exc)
    return f"{type(exc).__name__}: {exc}"


class WorkerPool:
    def __init__(self, settings: Settings, session_factory: Callable[[], Session],
                 idle_sleep: float = 1.0,
                 lock_retry_delays: tuple[float, ...] = LOCK_RETRY_DELAYS) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.idle_sleep = idle_sleep
        self.lock_retry_delays = tuple(lock_retry_delays)
        self._tasks: list[asyncio.Task] = []
        self._renderers: list[PdfRenderer] = []
        self._stopping = False

    async def start(self) -> None:
        with self.session_factory() as s:
            queue.requeue_stale(s)
        try:
            for _ in range(max(1, self.settings.workers)):
                r = PdfRenderer()
                await r.__aenter__()
                self._renderers.append(r)
        except BaseException:
            await self.stop()
            raise
        self._tasks = [asyncio.create_task(self._loop(r)) for r in self._renderers]

    async def stop(self) -> None:
        self._stopping = True
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await asyncio.gather(*(r.__aexit__(None, None, None) for r in self._renderers),
                             return_exceptions=True)
        self._tasks, self._renderers = [], []

    async def wait_idle(self, timeout: float | None = None) -> None:
        """Return once no report is pending or running (mainly for tests)."""
        def busy() -> int:
            with self.session_factory() as s:
                return s.scalar(select(func.count()).select_from(Report).where(
                    Report.status.in_(("pending", "running"))))

        async def _wait() -> None:
            while await asyncio.to_thread(busy):
                await asyncio.sleep(0.1)

        await asyncio.wait_for(_wait(), timeout)

    async def _loop(self, renderer: PdfRenderer) -> None:
        with self.session_factory() as session:  # each worker owns its session
            while not self._stopping:
                try:
                    report = await asyncio.to_thread(queue.claim_next, session)
                    if report is None:
                        await asyncio.sleep(self.idle_sleep)
                        continue
                    await self._process(session, renderer, report.id, report.host_id)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - keep the worker alive
                    log.exception("worker loop error")
                    session.rollback()
                    await asyncio.sleep(self.idle_sleep)

    async def _write(self, session: Session, fn: Callable[[], object], what: str) -> bool:
        """Run the committing write ``fn`` in a thread, retrying while SQLite is locked.

        Returns False when every attempt hit "database is locked"; other errors propagate.
        """
        delays = (0.0, *self.lock_retry_delays)
        for attempt, delay in enumerate(delays, 1):
            if delay:
                await asyncio.sleep(delay)
            try:
                await asyncio.to_thread(fn)
                return True
            except OperationalError as e:
                await asyncio.to_thread(session.rollback)
                if not _is_locked(e):
                    raise
                log.warning("database locked while %s (attempt %d/%d)", what, attempt,
                            len(delays))
        return False

    async def _process(self, session: Session, renderer: PdfRenderer, report_id: int,
                       host_id: int) -> None:
        request_id = None
        try:
            def prepare():
                host = session.get(Host, host_id)
                request = session.get(Request, host.request_id)
                ctx = generate.build_context_for_host(session, host_id, self.settings)
                out = generate.output_path(self.settings, request, host, session)
                rid = request.id
                session.rollback()
                return rid, ctx, out

            request_id, ctx, out = await asyncio.to_thread(prepare)
            html = await asyncio.to_thread(render_report_html, ctx)
            size = await renderer.render(html, out, ctx.classification, ctx.footer_text)

            def finish() -> None:
                # Report status and request finalisation share one write transaction, so
                # "no open report" never becomes visible before the request is finalised.
                queue.complete(session, report_id, str(out), size, commit=False)
                generate.finalize_if_done(session, request_id, commit=False)
                session.commit()

            if await self._write(session, finish, f"completing report {report_id}"):
                return
            error = "Could not save the finished report: database is locked."
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - one bad host must not stop the pool
            await asyncio.to_thread(session.rollback)
            log.warning("report %d failed: %s", report_id, _error_text(e))
            error = _error_text(e)
        await self._record_failure(session, report_id, host_id, request_id, error)

    async def _record_failure(self, session: Session, report_id: int, host_id: int,
                              request_id: int | None, error: str) -> None:
        """Mark the report failed (and finalise its request); if even that cannot be
        written, put the report back to `pending`. A report left `running` by a failure
        here is picked up by the periodic stale sweep."""
        def fail() -> None:
            queue.fail(session, report_id, error, commit=False)
            rid = request_id if request_id is not None else session.scalar(
                select(Host.request_id).where(Host.id == host_id))
            if rid is not None:
                generate.finalize_if_done(session, rid, commit=False)
            session.commit()

        try:
            if await self._write(session, fail, f"failing report {report_id}"):
                return
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - fall through to the best-effort reset
            await asyncio.to_thread(session.rollback)
            log.exception("could not mark report %d failed", report_id)
        try:
            if await self._write(session, lambda: queue.reset_pending(session, report_id),
                                 f"resetting report {report_id}"):
                log.error("report %d could not be finished or failed; reset to pending",
                          report_id)
                return
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            await asyncio.to_thread(session.rollback)
        log.error("report %d left running; the stale sweep will requeue it", report_id)
