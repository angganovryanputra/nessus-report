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
