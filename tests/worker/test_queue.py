import threading
from datetime import date

import pytest

from nessus_report.db.models import Client, Host, Report, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.worker import queue as q


@pytest.fixture
def engine(tmp_path):
    e = make_engine(tmp_path / "t.db")
    init_db(e)
    yield e
    e.dispose()


def _seed(engine, n):
    with SessionLocal(bind=engine) as s:
        c = Client(name="A")
        s.add(c)
        s.flush()
        r = Request(client_id=c.id, kind="new", ticket_no="T", requester="a", assessor="b",
                    report_date=date(2026, 1, 1), status="generating")
        s.add(r)
        s.flush()
        for i in range(n):
            h = Host(request_id=r.id, name=f"h{i}", ip=f"10.0.0.{i}")
            s.add(h)
            s.flush()
            s.add(Report(host_id=h.id, kind="new", status="pending"))
        s.commit()


def test_concurrent_claims_are_unique(engine):
    _seed(engine, 20)
    claimed, lock = [], threading.Lock()

    def work():
        with SessionLocal(bind=engine) as s:
            while (r := q.claim_next(s)) is not None:
                with lock:
                    claimed.append(r.id)

    ts = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(claimed) == 20 and len(set(claimed)) == 20
    with SessionLocal(bind=engine) as s:
        rows = s.query(Report).all()
        assert all(r.status == "running" and r.attempts == 1 for r in rows)


def test_claim_oldest_first_and_none_when_empty(engine):
    _seed(engine, 2)
    with SessionLocal(bind=engine) as s:
        a, b = q.claim_next(s), q.claim_next(s)
        assert a.id < b.id
        assert q.claim_next(s) is None


def test_complete_fail_and_requeue_stale(engine):
    _seed(engine, 3)
    with SessionLocal(bind=engine) as s:
        a, b, c = q.claim_next(s), q.claim_next(s), q.claim_next(s)
        q.complete(s, a.id, "/x.pdf", 10)
        q.fail(s, b.id, "boom")
        assert q.requeue_stale(s) == 1
        s.expire_all()
        ra, rb, rc = (s.get(Report, i.id) for i in (a, b, c))
        assert (ra.status, ra.pdf_path, ra.size) == ("done", "/x.pdf", 10)
        assert ra.finished_at is not None
        assert (rb.status, rb.error) == ("failed", "boom")
        assert rc.status == "pending"


def test_requeue_stale_caps_attempts(engine):
    _seed(engine, 1)
    with SessionLocal(bind=engine) as s:
        r = s.query(Report).one()
        r.status, r.attempts = "running", 3
        s.commit()
        assert q.requeue_stale(s) == 0
        s.expire_all()
        r = s.query(Report).one()
        assert (r.status, r.error) == ("failed", "too many attempts")
