import zipfile
from datetime import date

import pytest

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, Report, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services import generate
from nessus_report.services.ingest import ingest_file
from nessus_report.worker.runner import WorkerPool


@pytest.fixture
def engine(tmp_path):
    e = make_engine(tmp_path / "t.db")
    init_db(e)
    yield e
    e.dispose()


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key="x", data_dir=tmp_path / "data", workers=2,
                    auto_delete_nessus=False)


def _req(s, path=None):
    c = Client(name="Acme")
    s.add(c)
    s.flush()
    r = Request(client_id=c.id, kind="new", ticket_no="T", requester="a", assessor="Bob",
                report_date=date(2026, 1, 1), status="imported", nessus_path=str(path))
    s.add(r)
    s.commit()
    return r


def _hosts():
    item = {"plugin_id": 10, "plugin_name": "P", "family": "F", "severity": 3, "port": 443,
            "description": "d", "solution": "s"}
    return [{"name": f"10.0.0.{i}", "props": {"host-ip": f"10.0.0.{i}", "operating-system": "Linux",
                                              "HOST_START": "Mon Jan  5 10:00:00 2026"},
             "items": [item]} for i in (1, 2)]


def test_enqueue_skips_unselected_and_invalid(engine):
    with SessionLocal(bind=engine) as s:
        r = _req(s)
        for i, (sel, ok) in enumerate([(True, True), (False, True), (True, False)]):
            s.add(Host(request_id=r.id, name=f"h{i}", ip=f"1.1.1.{i}", selected=sel,
                       validation_ok=ok))
        s.commit()
        assert generate.enqueue_request(s, r.id) == 1
        assert generate.enqueue_request(s, r.id) == 1  # replaces, no duplicates
        assert s.query(Report).count() == 1
        s.refresh(r)
        assert r.status == "generating"


def test_end_to_end(engine, settings, write_nessus):
    p = write_nessus(_hosts())
    with SessionLocal(bind=engine) as s:
        r = _req(s, p)
        ingest_file(s, r.id, p, settings=settings)
        assert generate.enqueue_request(s, r.id) == 2
        rid = r.id

    async def run():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine))
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    import asyncio
    asyncio.run(run())

    with SessionLocal(bind=engine) as s:
        reps = s.query(Report).all()
        assert [x.status for x in reps] == ["done", "done"], [x.error for x in reps]
        from pathlib import Path
        for x in reps:
            assert Path(x.pdf_path).read_bytes().startswith(b"%PDF") and x.size > 0
        assert s.get(Request, rid).status == "generated"
        z = generate.zip_request(s, rid, settings)
        assert z == settings.data_dir / "output" / f"{rid}.zip"
        assert s.get(Request, rid).zip_path == str(z)
        names = sorted(zipfile.ZipFile(z).namelist())
        assert names == sorted(Path(x.pdf_path).name for x in reps)


def test_enqueue_nothing_qualifies_keeps_status(engine):
    with SessionLocal(bind=engine) as s:
        r = _req(s)
        s.add(Host(request_id=r.id, name="h", ip="1.1.1.1", selected=False))
        s.commit()
        assert generate.enqueue_request(s, r.id) == 0
        s.refresh(r)
        assert r.status == "imported"


def test_enqueue_skips_running_and_unlinks_old_pdf(engine, tmp_path):
    with SessionLocal(bind=engine) as s:
        r = _req(s)
        h1 = Host(request_id=r.id, name="a", ip="1.1.1.1")
        h2 = Host(request_id=r.id, name="b", ip="1.1.1.2")
        s.add_all([h1, h2])
        s.flush()
        old = tmp_path / "old.pdf"
        old.write_bytes(b"%PDF")
        s.add_all([Report(host_id=h1.id, kind="new", status="running"),
                   Report(host_id=h2.id, kind="new", status="done", pdf_path=str(old))])
        s.commit()
        assert generate.enqueue_request(s, r.id) == 1
        assert not old.exists()
        assert s.query(Report).filter_by(host_id=h1.id).one().status == "running"


def test_colliding_filenames_get_host_suffix(engine, settings, write_nessus):
    import asyncio
    from pathlib import Path
    p = write_nessus(_hosts())
    with SessionLocal(bind=engine) as s:
        r = _req(s, p)
        ingest_file(s, r.id, p, settings=settings)
        for h in s.query(Host).filter_by(request_id=r.id):
            h.ip, h.server_name = "10.9.9.9", "same"
        s.commit()
        generate.enqueue_request(s, r.id)
        rid = r.id

    async def run():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine))
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    asyncio.run(run())
    with SessionLocal(bind=engine) as s:
        reps = s.query(Report).all()
        assert [x.status for x in reps] == ["done", "done"], [x.error for x in reps]
        paths = {x.pdf_path for x in reps}
        assert len(paths) == 2 and any("_h" in Path(x).name for x in paths)
        z = generate.zip_request(s, rid, settings)
        assert len(zipfile.ZipFile(z).namelist()) == 2


def test_request_finalized_in_same_commit_as_last_report(engine, settings, write_nessus,
                                                         monkeypatch):
    """Once no report is pending/running, the request must already be `generated`.

    Regression: finalize_if_done used to run as a separate step after the report's own
    commit, so `wait_idle()` + `stop()` (or a shutdown) could land in between and leave the
    request stuck in `generating`. Pausing right after `queue.complete` returns makes
    that window deterministic.
    """
    import asyncio
    import time

    from nessus_report.worker import queue

    real = queue.complete

    def slow_complete(*a, **kw):
        out = real(*a, **kw)
        time.sleep(1.0)  # the report row may already be committed as `done` here
        return out

    monkeypatch.setattr(queue, "complete", slow_complete)
    p = write_nessus(_hosts())
    with SessionLocal(bind=engine) as s:
        r = _req(s, p)
        ingest_file(s, r.id, p, settings=settings)
        generate.enqueue_request(s, r.id)
        rid = r.id

    async def run():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine), idle_sleep=0.1)
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    asyncio.run(run())
    with SessionLocal(bind=engine) as s:
        assert [x.status for x in s.query(Report).all()] == ["done", "done"]
        assert s.get(Request, rid).status == "generated"


def test_failed_report_still_finalizes_request(engine, settings, write_nessus, monkeypatch):
    import asyncio

    real = generate.build_context_for_host
    with SessionLocal(bind=engine) as s:
        p = write_nessus(_hosts())
        r = _req(s, p)
        ingest_file(s, r.id, p, settings=settings)
        bad = s.query(Host).filter_by(request_id=r.id, ip="10.0.0.2").one().id
        generate.enqueue_request(s, r.id)
        rid = r.id

    def ctx_or_boom(session, host_id, st):
        if host_id == bad:
            raise RuntimeError("boom")
        return real(session, host_id, st)

    monkeypatch.setattr(generate, "build_context_for_host", ctx_or_boom)

    async def run():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine), idle_sleep=0.1)
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    asyncio.run(run())
    with SessionLocal(bind=engine) as s:
        st = {x.host_id: (x.status, x.error) for x in s.query(Report).all()}
        assert st[bad] == ("failed", "RuntimeError: boom")
        assert s.get(Request, rid).status == "generated"


def test_generation_time_reconcile_failure_fails_report(engine, settings, write_nessus,
                                                        monkeypatch):
    """Host data that no longer reconciles at generation time produces no PDF."""
    import asyncio

    from nessus_report.engine import analytics

    p = write_nessus(_hosts())
    with SessionLocal(bind=engine) as s:
        r = _req(s, p)
        ingest_file(s, r.id, p, settings=settings)
        assert generate.enqueue_request(s, r.id) == 2
        rid = r.id
        hid = s.query(Host).filter_by(request_id=rid).first().id

    real = analytics.group_findings

    def lossy(findings):
        groups = real(findings)
        g = groups[0]
        return [type(g)(g.key, g.title, g.is_package, g.findings[1:])] + groups[1:]

    monkeypatch.setattr(analytics, "group_findings", lossy)
    with SessionLocal(bind=engine) as s:
        with pytest.raises(generate.ReportValidationError, match="failed validation"):
            generate.build_context_for_host(s, hid, settings)

    async def run():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine), idle_sleep=0.1)
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    asyncio.run(run())
    with SessionLocal(bind=engine) as s:
        reps = s.query(Report).all()
        assert [x.status for x in reps] == ["failed", "failed"]
        for x in reps:
            assert x.error.startswith("Report not generated: host data failed validation")
            assert x.pdf_path is None
        assert not list((settings.data_dir / "output").rglob("*.pdf"))
        assert s.get(Request, rid).status == "generated"


def test_context_uses_client_fields(engine, settings, write_nessus):
    from nessus_report.db.models import Setting
    p = write_nessus(_hosts())
    with SessionLocal(bind=engine) as s:
        r = _req(s, p)
        c = s.get(Client, r.client_id)
        c.doc_number_pattern, c.report_title, c.footer_text = "X-{seq}", "Pentest", "Foot"
        s.commit()
        ingest_file(s, r.id, p, settings=settings)
        ids = [h.id for h in s.query(Host).filter_by(request_id=r.id).order_by(Host.id)]
        ctx = generate.build_context_for_host(s, ids[1], settings)
        assert ctx.doc_number == "X-002"
        assert (ctx.report_title, ctx.footer_text) == ("Pentest", "Foot")
        assert ctx.consultant_name == "PT. PGAS Telekomunikasi Nusantara (PGNCOM)"
        s.add(Setting(key="consultant_name", value="Other Firm"))
        s.commit()
        assert generate.build_context_for_host(s, ids[0], settings).consultant_name == "Other Firm"


def test_request_cover_color_overrides_client_brand_color(engine, settings, write_nessus):
    p = write_nessus(_hosts())
    with SessionLocal(bind=engine) as s:
        r = _req(s, p)
        s.get(Client, r.client_id).brand_color = "#0B6E79"
        s.commit()
        ingest_file(s, r.id, p, settings=settings)
        hid = s.query(Host).filter_by(request_id=r.id).order_by(Host.id).first().id
        assert generate.build_context_for_host(s, hid, settings).brand_color == "#0B6E79"
        assert generate.build_rollup_context(s, r.id, settings).brand_color == "#0B6E79"
        r.cover_color = "#1A2B3C"
        s.commit()
        assert generate.build_context_for_host(s, hid, settings).brand_color == "#1A2B3C"
        assert generate.build_rollup_context(s, r.id, settings).brand_color == "#1A2B3C"
