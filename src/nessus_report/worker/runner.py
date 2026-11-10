from __future__ import annotations

import asyncio
import logging
from typing import Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from nessus_report.config import Settings
from nessus_report.db.models import Host, Report, Request
from nessus_report.engine.render.html import render_report_html
from nessus_report.engine.render.pdf import PdfRenderer
from nessus_report.services import generate
from nessus_report.worker import queue

log = logging.getLogger(__name__)


class WorkerPool:
    def __init__(self, settings: Settings, session_factory: Callable[[], Session],
                 idle_sleep: float = 1.0) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.idle_sleep = idle_sleep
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
            html = render_report_html(ctx)
            size = await renderer.render(html, out, ctx.classification)

            def finish() -> None:
                # Report status and request finalisation share one write transaction, so
                # "no open report" never becomes visible before the request is finalised.
                queue.complete(session, report_id, str(out), size, commit=False)
                generate.finalize_if_done(session, request_id, commit=False)
                session.commit()

            await asyncio.to_thread(finish)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - one bad host must not stop the pool
            session.rollback()
            error = f"{type(e).__name__}: {e}"

            def fail() -> None:
                queue.fail(session, report_id, error, commit=False)
                rid = request_id if request_id is not None else session.scalar(
                    select(Host.request_id).where(Host.id == host_id))
                if rid is not None:
                    generate.finalize_if_done(session, rid, commit=False)
                session.commit()

            await asyncio.to_thread(fail)
