import os
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, InventoryEntry, Report, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.engine.models import HostData
from nessus_report.services import storage
from nessus_report.services.storage import (
    ClientHasRequestsError,
    HasRetestsError,
    RequestBusyError,
)


@pytest.fixture
def engine(tmp_path):
    e = make_engine(tmp_path / "t.db")
    init_db(e)
    yield e
    e.dispose()


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key="x", data_dir=tmp_path / "data", tmp_ttl_days=7)


@pytest.fixture
def session(engine):
    with SessionLocal(bind=engine) as s:
        yield s


def _client(s, name="Acme", **kw):
    c = Client(name=name, **kw)
    s.add(c)
    s.flush()
    return c


def _request(s, settings, client, sizes=(100, 200), zip_size=50, nessus_size=1000,
             kind="new", parent_id=None, status="generated"):
    d = settings.data_dir
    r = Request(client_id=client.id, kind=kind, parent_id=parent_id, ticket_no="T", requester="a",
                assessor="b", report_date=date(2026, 1, 1), status=status)
    s.add(r)
    s.flush()
    out = d / "output" / str(r.id)
    out.mkdir(parents=True, exist_ok=True)
    (d / "uploads").mkdir(parents=True, exist_ok=True)
    for i, size in enumerate(sizes):
        pdf = out / f"h{i}.pdf"
        pdf.write_bytes(b"x" * size)
        h = Host(request_id=r.id, name=f"10.0.0.{i}", ip=f"10.0.0.{i}")
        h.store(HostData(name=h.name, ip=h.ip))
        s.add(h)
        s.flush()
        s.add(Report(host_id=h.id, kind=kind, status="done", pdf_path=str(pdf), size=size))
    z = d / "output" / f"{r.id}.zip"
    z.write_bytes(b"z" * zip_size)
    n = d / "uploads" / f"{r.id}.nessus"
    n.write_bytes(b"n" * nessus_size)
    r.zip_path, r.nessus_path = str(z), str(n)
    s.commit()
    return r


def test_disk_usage(session, settings):
    c = _client(session)
    _request(session, settings, c)
    u = storage.disk_usage(settings)
    assert u.data_dir_bytes == 100 + 200 + 50 + 1000
    assert u.total >= u.used and u.free > 0


def test_request_file_sizes_largest_first(session, settings):
    c = _client(session)
    small = _request(session, settings, c, sizes=(10,), zip_size=5, nessus_size=5)
    big = _request(session, settings, c, sizes=(500,), zip_size=5, nessus_size=5)
    res = storage.request_file_sizes(session, settings)
    assert [(r.id, n) for r, n in res] == [(big.id, 510), (small.id, 20)]


def test_delete_request_files_frees_bytes_keeps_data(session, settings):
    c = _client(session)
    r = _request(session, settings, c)
    freed = storage.delete_request_files(session, settings, r.id)
    assert freed == 100 + 200 + 50 + 1000
    session.refresh(r)
    assert r.status == "archived" and r.zip_path is None and r.nessus_path is None
    assert not (settings.data_dir / "output" / str(r.id)).exists()
    assert not (settings.data_dir / "output" / f"{r.id}.zip").exists()
    hosts = session.scalars(select(Host).where(Host.request_id == r.id)).all()
    assert len(hosts) == 2 and hosts[0].load().ip == "10.0.0.0"
    assert all(rp.pdf_path is None for rp in session.scalars(select(Report)))
    assert storage.delete_request_files(session, settings, r.id) == 0


def test_delete_files_skips_paths_outside_data_dir(session, settings, tmp_path):
    c = _client(session)
    r = _request(session, settings, c)
    outside = tmp_path / "outside.nessus"
    outside.write_bytes(b"keep")
    r.nessus_path = str(outside)
    session.commit()
    freed = storage.delete_request_files(session, settings, r.id)
    assert outside.exists() and freed == 350


def test_delete_request_removes_rows_and_files(session, settings):
    c = _client(session)
    r = _request(session, settings, c)
    rid = r.id
    storage.delete_request(session, settings, rid)
    assert session.get(Request, rid) is None
    assert session.scalars(select(Host)).all() == []
    assert session.scalars(select(Report)).all() == []
    assert not (settings.data_dir / "output" / str(rid)).exists()


def test_delete_request_with_retest_raises_without_force(session, settings):
    c = _client(session)
    p = _request(session, settings, c)
    ch = _request(session, settings, c, kind="retest", parent_id=p.id)
    with pytest.raises(HasRetestsError):
        storage.delete_request(session, settings, p.id)
    assert session.get(Request, p.id) is not None
    assert (settings.data_dir / "output" / str(p.id)).exists()
    storage.delete_request(session, settings, p.id, force=True)
    assert session.get(Request, p.id) is None and session.get(Request, ch.id) is None


def test_janitor_tmp_ttl_with_fake_now(session, settings):
    tmp = settings.data_dir / "tmp"
    tmp.mkdir(parents=True)
    old, new = tmp / "old.bin", tmp / "new.bin"
    olddir = tmp / "olddir"
    olddir.mkdir()
    (olddir / "f").write_bytes(b"1")
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    for p, age in ((old, 8), (new, 6), (olddir, 9), (olddir / "f", 9)):
        p.write_bytes(b"1") if p.is_file() or not p.exists() else None
        ts = (now - timedelta(days=age)).timestamp()
        os.utime(p, (ts, ts))
    storage.janitor(session, settings, now)
    assert not old.exists() and not olddir.exists() and new.exists()


def test_janitor_retention(session, settings):
    c = _client(session)
    old = _request(session, settings, c)
    recent = _request(session, settings, c)
    pending = _request(session, settings, c, status="imported")
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    for r, age in ((old, 40), (recent, 5), (pending, 40)):
        ts = (now - timedelta(days=age)).timestamp()
        os.utime(r.zip_path, (ts, ts))
    # retention disabled -> nothing happens
    storage.janitor(session, settings, now)
    assert session.get(Request, old.id).status == "generated"
    settings.retention_days = 30
    storage.janitor(session, settings, now)
    session.expire_all()
    assert session.get(Request, old.id).status == "archived"
    assert session.get(Request, recent.id).status == "generated"
    assert session.get(Request, pending.id).status == "imported"


def test_delete_client_refuses_then_force(session, settings):
    c = _client(session, logo_path="acme.png")
    assets = settings.data_dir / "assets"
    assets.mkdir(parents=True)
    (assets / "acme.png").write_bytes(b"png")
    (assets / "keep.png").write_bytes(b"png")
    session.add(InventoryEntry(client_id=c.id, ip="10.0.0.1", server_name="a"))
    p = _request(session, settings, c)
    _request(session, settings, c, kind="retest", parent_id=p.id)
    cid = c.id
    with pytest.raises(ClientHasRequestsError):
        storage.delete_client(session, settings, cid)
    storage.delete_client(session, settings, cid, force=True)
    assert session.get(Client, cid) is None
    assert session.scalars(select(Request)).all() == []
    assert session.scalars(select(InventoryEntry)).all() == []
    assert not (assets / "acme.png").exists() and (assets / "keep.png").exists()


def test_delete_client_without_requests(session, settings):
    c = _client(session)
    storage.delete_client(session, settings, c.id)
    assert session.get(Client, c.id) is None


@pytest.mark.parametrize("status", ["generating", "importing"])
def test_busy_request_guarded(session, settings, status):
    c = _client(session)
    r = _request(session, settings, c, status=status)
    with pytest.raises(RequestBusyError):
        storage.delete_request_files(session, settings, r.id)
    with pytest.raises(RequestBusyError):
        storage.delete_request(session, settings, r.id)
    with pytest.raises(RequestBusyError):
        storage.delete_request_files(session, settings, r.id)
    assert (settings.data_dir / "output" / str(r.id)).exists()
    storage.delete_request(session, settings, r.id, force=True)
    assert session.get(Request, r.id) is None


def test_size_survives_vanished_file(tmp_path, monkeypatch):
    d = tmp_path / "d"
    d.mkdir()
    (d / "a").write_bytes(b"x" * 10)
    (d / "gone").write_bytes(b"x" * 99)
    (d / "b").write_bytes(b"x" * 5)
    real = os.lstat

    def fake(path, *a, **k):
        if str(path).endswith("gone"):
            raise FileNotFoundError(path)
        return real(path, *a, **k)

    monkeypatch.setattr(os, "lstat", fake)
    assert storage._size(d) == 15


def test_request_deletion_limited_to_output_and_uploads(session, settings):
    c = _client(session)
    r = _request(session, settings, c)
    assets = settings.data_dir / "assets"
    assets.mkdir(parents=True)
    logo = assets / "logo.png"
    logo.write_bytes(b"png")
    rp = session.scalars(select(Report)).first()
    rp.pdf_path = str(logo)
    session.commit()
    storage.delete_request_files(session, settings, r.id)
    assert logo.exists()
    storage.delete_request(session, settings, r.id)
    assert logo.exists()
