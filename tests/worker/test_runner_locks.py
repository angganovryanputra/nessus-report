"""Worker result writes under SQLite lock contention, and the stale-running sweep."""
import asyncio
import sqlite3
import threading
from datetime import date, datetime, timedelta, timezone

import pytest

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, Report, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services import generate
from nessus_report.services.ingest import ingest_file
from nessus_report.worker import queue, runner
from nessus_report.worker.runner import WorkerPool

FAST = (0.05, 0.05, 0.05, 0.05)


@pytest.fixture
def engine(tmp_path):
    e = make_engine(tmp_path / "t.db", busy_timeout_ms=100)  # shortened busy timeout
    init_db(e)
    yield e
    e.dispose()


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key="x", data_dir=tmp_path / "data", workers=1,
                    auto_delete_nessus=False)


def _one_host_request(engine, write_nessus):
    item = {"plugin_id": 10, "plugin_name": "P", "family": "F", "severity": 3, "port": 443,
            "description": "d", "solution": "s"}
    p = write_nessus([{"name": "10.0.0.1", "props": {"host-ip": "10.0.0.1",
                                                     "HOST_START": "Mon Jan  5 10:00:00 2026"},
                       "items": [item]}])
    with SessionLocal(bind=engine) as s:
        c = Client(name="Acme")
        s.add(c)
        s.flush()
        r = Request(client_id=c.id, kind="new", ticket_no="T", requester="a", assessor="b",
                    report_date=date(2026, 1, 1), status="imported", nessus_path=str(p))
        s.add(r)
        s.commit()
        ingest_file(s, r.id, p, settings=Settings(secret_key="x", auto_delete_nessus=False))
        assert generate.enqueue_request(s, r.id) == 1
        return r.id


class WriteLock:
    """Holds a write transaction open on its own connection until released."""

    def __init__(self, engine):
        self.db = engine.url.database
        self.con = None
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            if self.con is None:
                self.con = sqlite3.connect(self.db, timeout=5, check_same_thread=False,
                                           isolation_level=None)
                self.con.execute("BEGIN IMMEDIATE")

    def release(self):
        with self.lock:
            if self.con is not None:
                self.con.execute("ROLLBACK")
                self.con.close()
                self.con = None


def _run(engine, settings, delays):
    async def go():
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine), idle_sleep=0.05,
                          lock_retry_delays=delays)
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    asyncio.run(go())


def _lock_after_render(monkeypatch, lock, times=1):
    """Take the DB write lock once rendering has started (before the result write)."""
    real = runner.render_report_html
    state = {"n": 0}

    def render_then_lock(ctx):
        html = real(ctx)
        state["n"] += 1
        if state["n"] <= times:
            lock.acquire()
        return html

    monkeypatch.setattr(runner, "render_report_html", render_then_lock)


def test_completion_retries_until_lock_released(engine, settings, write_nessus, monkeypatch):
    rid = _one_host_request(engine, write_nessus)
    lock = WriteLock(engine)
    _lock_after_render(monkeypatch, lock)
    real_complete = queue.complete
    calls = {"n": 0}

    def complete(*a, **kw):
        calls["n"] += 1
        if calls["n"] == 3:  # the first two attempts ran into the lock (busy timeout)
            lock.release()
        return real_complete(*a, **kw)

    monkeypatch.setattr(queue, "complete", complete)
    try:
        _run(engine, settings, FAST)
    finally:
        lock.release()
    assert calls["n"] == 3
    with SessionLocal(bind=engine) as s:
        rep = s.query(Report).one()
        assert (rep.status, rep.attempts) == ("done", 1)
        assert s.get(Request, rid).status == "generated"


def test_unwritable_result_resets_to_pending_then_finishes(engine, settings, write_nessus,
                                                           monkeypatch):
    """complete() and fail() both stay locked: the report goes back to pending (never stuck
    running), is retried, and the request is finalised."""
    rid = _one_host_request(engine, write_nessus)
    lock = WriteLock(engine)
    _lock_after_render(monkeypatch, lock)
    counts = {"complete": 0, "fail": 0, "reset": 0}
    real = {"complete": queue.complete, "fail": queue.fail, "reset": queue.reset_pending}

    def counting(name):
        def fn(*a, **kw):
            counts[name] += 1
            if name == "reset":
                lock.release()  # the lock goes away only after fail() gave up
            return real[name](*a, **kw)
        return fn

    monkeypatch.setattr(queue, "complete", counting("complete"))
    monkeypatch.setattr(queue, "fail", counting("fail"))
    monkeypatch.setattr(queue, "reset_pending", counting("reset"))
    try:
        _run(engine, settings, FAST)
    finally:
        lock.release()
    # first run: 5 locked complete attempts + 5 locked fail attempts + 1 reset;
    # second run: 1 successful complete.
    assert counts == {"complete": 6, "fail": 5, "reset": 1}
    with SessionLocal(bind=engine) as s:
        rep = s.query(Report).one()
        assert (rep.status, rep.attempts) == ("done", 2)
        assert s.get(Request, rid).status == "generated"


def test_locked_complete_then_fail_succeeds(engine, settings, write_nessus, monkeypatch):
    rid = _one_host_request(engine, write_nessus)
    lock = WriteLock(engine)
    _lock_after_render(monkeypatch, lock)
    real_fail = queue.fail

    def fail(*a, **kw):
        lock.release()
        return real_fail(*a, **kw)

    monkeypatch.setattr(queue, "fail", fail)
    try:
        _run(engine, settings, FAST)
    finally:
        lock.release()
    with SessionLocal(bind=engine) as s:
        rep = s.query(Report).one()
        assert rep.status == "failed" and "database is locked" in rep.error
        assert s.get(Request, rid).status == "generated"


# ------------------------------------------------------------------ stale sweep

def _seed_running(engine, specs):
    """specs: list of (started_at, attempts); returns (request_id, [report ids])."""
    with SessionLocal(bind=engine) as s:
        c = Client(name="A")
        s.add(c)
        s.flush()
        r = Request(client_id=c.id, kind="new", ticket_no="T", requester="a", assessor="b",
                    report_date=date(2026, 1, 1), status="generating")
        s.add(r)
        s.flush()
        ids = []
        for i, (started, attempts) in enumerate(specs):
            h = Host(request_id=r.id, name=f"h{i}", ip=f"10.0.0.{i}")
            s.add(h)
            s.flush()
            rep = Report(host_id=h.id, kind="new", status="running", attempts=attempts,
                         started_at=started)
            s.add(rep)
            s.flush()
            ids.append(rep.id)
        s.commit()
        return r.id, ids


NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)


def test_stale_sweep_requeues_old_running(engine):
    rid, (old, fresh, capped) = _seed_running(engine, [
        (NOW - timedelta(minutes=31), 1),
        (NOW - timedelta(minutes=5), 1),
        (NOW - timedelta(hours=2), 3),
    ])
    with SessionLocal(bind=engine) as s:
        assert queue.requeue_stuck(s, now=NOW) == 1
        s.expire_all()
        st = {i: (s.get(Report, i).status, s.get(Report, i).started_at) for i in (old, fresh, capped)}
        assert st[old] == ("pending", None)
        assert st[fresh][0] == "running"
        assert st[capped][0] == "failed" and s.get(Report, capped).error == "too many attempts"
        assert s.get(Request, rid).status == "generating"  # `fresh` is still running
        # a later sweep, once `fresh` is old too, leaves nothing running
        assert queue.requeue_stuck(s, now=NOW + timedelta(hours=1)) == 1
        s.expire_all()
        assert s.get(Report, fresh).status == "pending"


def test_stale_sweep_finalises_request_when_last_report_fails(engine):
    rid, (capped,) = _seed_running(engine, [(NOW - timedelta(hours=1), 3)])
    with SessionLocal(bind=engine) as s:
        assert queue.requeue_stuck(s, now=NOW) == 0
        s.expire_all()
        assert s.get(Report, capped).status == "failed"
        assert s.get(Request, rid).status == "generated"


def test_stale_sweep_falls_back_to_created_at(engine):
    _, (rep,) = _seed_running(engine, [(None, 1)])
    with SessionLocal(bind=engine) as s:
        assert queue.requeue_stuck(s, now=datetime.now(timezone.utc)) == 0  # just created
        assert queue.requeue_stuck(
            s, now=datetime.now(timezone.utc) + timedelta(minutes=31)) == 1
        s.expire_all()
        assert s.get(Report, rep).status == "pending"


def test_claim_sets_started_at(engine):
    _seed_running(engine, [])
    with SessionLocal(bind=engine) as s:
        h = s.query(Host).first() or Host(request_id=s.query(Request).one().id, name="x",
                                          ip="10.0.0.9")
        s.add(h)
        s.flush()
        s.add(Report(host_id=h.id, kind="new", status="pending"))
        s.commit()
        before = datetime.now(timezone.utc) - timedelta(seconds=1)
        r = queue.claim_next(s)
        assert r.status == "running" and r.started_at is not None and r.started_at >= before


def test_migration_adds_started_at(tmp_path):
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY, host_id INTEGER, kind VARCHAR(10),"
                " status VARCHAR(10), pdf_path VARCHAR(500), size INTEGER, attempts INTEGER,"
                " error TEXT, created_at DATETIME, finished_at DATETIME)")
    con.commit()
    con.close()
    e = make_engine(db)
    init_db(e)
    init_db(e)  # idempotent
    e.dispose()
    con = sqlite3.connect(db)
    cols = {row[1] for row in con.execute("PRAGMA table_info(reports)")}
    con.close()
    assert "started_at" in cols


def test_render_and_merge_run_off_the_event_loop(engine, settings, write_nessus, monkeypatch):
    from nessus_report.engine.render import pdf

    _one_host_request(engine, write_nessus)
    loop_thread = {}
    seen = {}
    real_html, real_merge = runner.render_report_html, pdf._merge

    def html(ctx):
        seen["html"] = threading.get_ident()
        return real_html(ctx)

    def merge(*a):
        seen["merge"] = threading.get_ident()
        return real_merge(*a)

    monkeypatch.setattr(runner, "render_report_html", html)
    monkeypatch.setattr(pdf, "_merge", merge)

    async def go():
        loop_thread["id"] = threading.get_ident()
        pool = WorkerPool(settings, lambda: SessionLocal(bind=engine), idle_sleep=0.05)
        await pool.start()
        try:
            await pool.wait_idle(timeout=120)
        finally:
            await pool.stop()

    asyncio.run(go())
    assert set(seen) == {"html", "merge"}
    assert loop_thread["id"] not in seen.values()
