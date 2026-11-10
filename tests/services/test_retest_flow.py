import asyncio
import shutil
from datetime import date
from pathlib import Path

import pytest
from pypdf import PdfReader

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, Report, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services import generate
from nessus_report.services.ingest import ingest_file
from nessus_report.worker.runner import WorkerPool

NOTE = "This host was not part of the initial assessment scope."


@pytest.fixture
def engine(tmp_path):
    e = make_engine(tmp_path / "t.db")
    init_db(e)
    yield e
    e.dispose()


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key="x", data_dir=tmp_path / "data", workers=2, auto_delete_nessus=False)


def _host(ip, plugin_ids, start="Mon Jan  5 10:00:00 2026"):
    items = [{"plugin_id": p, "plugin_name": f"P{p}", "family": "F", "severity": 3, "port": 443,
              "description": "d", "solution": "s"} for p in plugin_ids]
    return {"name": ip, "props": {"host-ip": ip, "operating-system": "Linux", "HOST_START": start},
            "items": items}


def _req(s, client, path, kind="new", parent_id=None):
    r = Request(client_id=client.id, kind=kind, parent_id=parent_id, ticket_no="T", requester="a",
                assessor="Bob", report_date=date(2026, 2, 1), status="imported",
                nessus_path=str(path))
    s.add(r)
    s.commit()
    return r


def _setup(engine, settings, write_nessus, tmp_path, initial, retest):
    p1 = write_nessus(initial)
    p1b = tmp_path / "initial.nessus"
    shutil.copy(p1, p1b)
    p2 = write_nessus(retest)
    with SessionLocal(bind=engine) as s:
        c = Client(name="Acme")
        s.add(c)
        s.flush()
        r1 = _req(s, c, p1b)
        ingest_file(s, r1.id, p1b, settings=settings)
        r1.status = "generated"
        s.commit()
        r2 = _req(s, c, p2, kind="retest", parent_id=r1.id)
        ingest_file(s, r2.id, p2, settings=settings)
        return r1.id, r2.id


def _run(engine, settings):
    async def go():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine), idle_sleep=0.1)
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()
    asyncio.run(go())


def _text(path):
    return "\n".join(p.extract_text() for p in PdfReader(path).pages)


def test_retest_pdf_and_out_of_scope_and_missing(engine, settings, write_nessus, tmp_path):
    r1, r2 = _setup(engine, settings, write_nessus, tmp_path,
                    [_host("10.0.0.1", [10, 11]), _host("10.0.0.2", [10])],
                    [_host("10.0.0.1", [10]), _host("10.0.0.9", [10], "Mon Feb  2 10:00:00 2026")])
    with SessionLocal(bind=engine) as s:
        assert generate.missing_in_retest(s, r2) == ["10.0.0.2"]
        assert generate.missing_in_retest(s, r1) == []
        h1 = s.query(Host).filter_by(request_id=r2, ip="10.0.0.1").one()
        h9 = s.query(Host).filter_by(request_id=r2, ip="10.0.0.9").one()
        c1 = generate.build_context_for_host(s, h1.id, settings)
        c9 = generate.build_context_for_host(s, h9.id, settings)
        assert c1.retest is not None and not c1.out_of_initial_scope
        assert c9.retest is None and c9.out_of_initial_scope
        assert generate.enqueue_request(s, r2) == 2
    _run(engine, settings)
    with SessionLocal(bind=engine) as s:
        reps = {s.get(Host, x.host_id).ip: x for x in s.query(Report).all()}
        assert all(x.status == "done" for x in reps.values()), [x.error for x in reps.values()]
        t1 = _text(reps["10.0.0.1"].pdf_path)
        t9 = _text(reps["10.0.0.9"].pdf_path)
    assert "(Retest)" in t1 and NOTE not in " ".join(t1.split())
    assert NOTE in " ".join(t9.split())


def test_parent_files_deleted_comparison_still_produced(engine, settings, write_nessus, tmp_path):
    r1, r2 = _setup(engine, settings, write_nessus, tmp_path,
                    [_host("10.0.0.1", [10, 11])], [_host("10.0.0.1", [10])])
    with SessionLocal(bind=engine) as s:
        parent = s.get(Request, r1)
        shutil.rmtree(settings.data_dir / "output" / str(r1), ignore_errors=True)
        Path(parent.nessus_path).unlink(missing_ok=True)
        assert not Path(parent.nessus_path).exists()
        h = s.query(Host).filter_by(request_id=r2).one()
        ctx = generate.build_context_for_host(s, h.id, settings)
        assert ctx.retest is not None and not ctx.out_of_initial_scope


def test_scan_date_falls_back_to_host_data_then_created_at(engine, settings, write_nessus, tmp_path):
    r1, r2 = _setup(engine, settings, write_nessus, tmp_path,
                    [_host("10.0.0.1", [10])], [_host("10.0.0.1", [10])])
    with SessionLocal(bind=engine) as s:
        s.get(Request, r1).scan_start = None
        s.commit()
        h = s.query(Host).filter_by(request_id=r2).one()
        ctx = generate.build_context_for_host(s, h.id, settings)
        assert ctx.retest.initial_scan_date == date(2026, 1, 5)
        ph = s.query(Host).filter_by(request_id=r1).one()
        hd = ph.load()
        hd.scan_start = None
        ph.store(hd)
        s.commit()
        ctx = generate.build_context_for_host(s, h.id, settings)
        assert ctx.retest.initial_scan_date == s.get(Request, r1).created_at.date()


def test_missing_in_retest_empty_for_non_retest(engine):
    with SessionLocal(bind=engine) as s:
        c = Client(name="A")
        s.add(c)
        s.flush()
        r = _req(s, c, "x")
        assert generate.missing_in_retest(s, r.id) == []
