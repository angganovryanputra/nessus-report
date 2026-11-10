from datetime import date, datetime, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from nessus_report.db.models import Client, Host, InventoryEntry, Report, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.engine.models import Finding, HostData


@pytest.fixture
def session(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    with SessionLocal(bind=engine) as s:
        yield s
    engine.dispose()


def _request(session):
    c = Client(name="Acme")
    session.add(c)
    session.flush()
    r = Request(client_id=c.id, kind="new", ticket_no="T1", requester="a", assessor="b",
                report_date=date(2026, 1, 1), status="draft", source_filename="s.nessus")
    session.add(r)
    session.flush()
    return c, r


def _host_data():
    f = Finding(plugin_id=1, plugin_name="p", family="f", severity=3, port=443,
                protocol="tcp", svc_name="www", cves=["CVE-1"], kev_date=date(2024, 1, 2))
    return HostData(name="h1", ip="10.0.0.1", os="Linux", credentialed=True,
                    scan_start=datetime(2026, 1, 1, 10, 0), findings=[f], services=[f],
                    raw_counts={3: 1, 0: 5})


def test_pragmas(session):
    assert session.execute(text("PRAGMA foreign_keys")).scalar() == 1
    assert session.execute(text("PRAGMA journal_mode")).scalar().lower() == "wal"


def test_defaults(session):
    c, r = _request(session)
    session.commit()
    assert c.brand_color == "#0B6E79" and c.default_cover == "A"
    assert r.classification == "Confidential"
    assert c.created_at is not None


def test_host_store_load_roundtrip(session):
    _, r = _request(session)
    hd = _host_data()
    h = Host(request_id=r.id, name=hd.name, ip=hd.ip)
    h.store(hd)
    session.add(h)
    session.commit()
    session.expire_all()
    h2 = session.scalars(select(Host)).one()
    assert h2.load() == hd
    assert h2.fqdn is None


def test_delete_request_cascades(session):
    _, r = _request(session)
    h = Host(request_id=r.id, name="h1", ip="10.0.0.1", data_gz=b"")
    session.add(h)
    session.flush()
    session.add(Report(host_id=h.id, kind="new", status="pending"))
    session.commit()
    session.delete(r)
    session.commit()
    assert session.scalars(select(Host)).all() == []
    assert session.scalars(select(Report)).all() == []


def test_db_level_cascade(session):
    _, r = _request(session)
    h = Host(request_id=r.id, name="h1", ip="10.0.0.1", data_gz=b"")
    session.add(h)
    session.flush()
    session.add(Report(host_id=h.id, kind="new", status="pending"))
    session.commit()
    session.execute(text("DELETE FROM requests"))
    session.commit()
    assert session.execute(text("SELECT count(*) FROM hosts")).scalar() == 0
    assert session.execute(text("SELECT count(*) FROM reports")).scalar() == 0


def test_inventory_unique(session):
    c, _ = _request(session)
    session.add(InventoryEntry(client_id=c.id, ip="10.0.0.1", server_name="a"))
    session.commit()
    session.add(InventoryEntry(client_id=c.id, ip="10.0.0.1", server_name="b"))
    with pytest.raises(IntegrityError):
        session.commit()


def test_client_delete_cascades_inventory(session):
    c = Client(name="Solo")
    c.inventory.append(InventoryEntry(ip="10.0.0.9"))
    session.add(c)
    session.commit()
    session.delete(c)
    session.commit()
    assert session.scalars(select(InventoryEntry)).all() == []


def test_datetimes_roundtrip_aware(session):
    from datetime import timedelta
    _, r = _request(session)
    ss = datetime(2026, 3, 4, 12, 0, tzinfo=timezone(timedelta(hours=7)))
    r.scan_start = ss
    session.commit()
    session.expire_all()
    r2 = session.scalars(select(Request)).one()
    assert r2.scan_start.tzinfo is not None
    assert r2.scan_start == ss
    assert r2.created_at.tzinfo is not None
    assert r2.created_at <= datetime.now(timezone.utc)


def test_restrict_client_with_requests(session):
    c, _ = _request(session)
    session.commit()
    with pytest.raises(IntegrityError):
        session.execute(text("DELETE FROM clients"))


def test_restrict_parent_with_child(session):
    c, parent = _request(session)
    session.add(Request(client_id=c.id, kind="retest", parent_id=parent.id, ticket_no="T2",
                        requester="a", assessor="b", report_date=date(2026, 1, 2),
                        status="draft"))
    session.commit()
    with pytest.raises(IntegrityError):
        session.execute(text("DELETE FROM requests WHERE id = :i"), {"i": parent.id})
