from datetime import date

import pytest

from nessus_report.db.models import Client, Host, InventoryEntry, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services.inventory import (
    export_inventory_csv,
    import_inventory_csv,
    parse_bulk_names,
    resolve_server_name,
    upsert_names,
)


@pytest.fixture
def session(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    with SessionLocal(bind=engine) as s:
        yield s
    engine.dispose()


def _setup(session):
    c = Client(name="Acme")
    session.add(c)
    session.flush()
    r = Request(client_id=c.id, kind="new", ticket_no="T", requester="a", assessor="b",
                report_date=date(2026, 1, 1), status="imported")
    session.add(r)
    session.flush()
    for ip in ("10.1.1.5", "10.1.1.6"):
        session.add(Host(request_id=r.id, name=ip, ip=ip))
    session.flush()
    return c, r


def test_parse_bulk_names():
    assert parse_bulk_names("10.1.1.5\tDB Prod\n\nfoo\tbar\n10.1.1.6;Web") == {
        "10.1.1.5": "DB Prod", "10.1.1.6": "Web"}


def test_parse_bulk_names_comma_ipv6_and_crlf():
    text = "10.0.0.1,App\r\n2001:db8::1\tV6 Host\r\n999.1.1.1,Bad\r\n10.0.0.2,\r\n"
    assert parse_bulk_names(text) == {"10.0.0.1": "App", "2001:db8::1": "V6 Host"}


def test_resolve_prefers_inventory_then_fqdn(session):
    c, _ = _setup(session)
    session.add(InventoryEntry(client_id=c.id, ip="10.1.1.5", server_name="Inv"))
    session.flush()
    assert resolve_server_name(session, c.id, "10.1.1.5", "x.local") == "Inv"
    assert resolve_server_name(session, c.id, "10.1.1.9", "x.local") == "x.local"
    assert resolve_server_name(session, c.id, "10.1.1.9", None) is None


def test_upsert_names_sets_hosts_and_inventory(session):
    c, r = _setup(session)
    upsert_names(session, r.id, {"10.1.1.5": "A"})
    upsert_names(session, r.id, {"10.1.1.5": "A2", "10.1.1.6": "B"})
    hosts = {h.ip: h.server_name for h in r.hosts}
    assert hosts == {"10.1.1.5": "A2", "10.1.1.6": "B"}
    inv = {e.ip: e.server_name for e in session.query(InventoryEntry).filter_by(client_id=c.id)}
    assert inv == {"10.1.1.5": "A2", "10.1.1.6": "B"}


def test_csv_roundtrip(session):
    c, _ = _setup(session)
    assert import_inventory_csv(session, c.id, "ip,server_name\n10.1.1.5,\"DB, Prod\"\n10.1.1.6,Web\nbad,x\n") == 2
    out = export_inventory_csv(session, c.id)
    assert out.splitlines()[0] == "ip,server_name"
    assert '10.1.1.5,"DB, Prod"' in out
    assert import_inventory_csv(session, c.id, "ip,server_name\n10.1.1.6,Web2\n") == 1
    assert resolve_server_name(session, c.id, "10.1.1.6", None) == "Web2"


def test_ipv6_case_insensitive_match(session):
    c, r = _setup(session)
    session.add(Host(request_id=r.id, name="v6", ip="2001:DB8::1"))
    session.flush()
    assert parse_bulk_names("2001:DB8::A\tX") == {"2001:db8::a": "X"}
    upsert_names(session, r.id, {"2001:db8::1": "V6"})
    assert resolve_server_name(session, c.id, "2001:DB8::1", None) == "V6"
    assert {h.ip: h.server_name for h in r.hosts}["2001:DB8::1"] == "V6"


def test_csv_bom_header(session):
    c, _ = _setup(session)
    assert import_inventory_csv(session, c.id, "\ufeffip,server_name\n10.1.1.5,A\n") == 1


def test_blank_name_clears(session):
    c, r = _setup(session)
    upsert_names(session, r.id, {"10.1.1.5": " A "})
    assert resolve_server_name(session, c.id, "10.1.1.5", None) == "A"
    upsert_names(session, r.id, {"10.1.1.5": "  "})
    assert resolve_server_name(session, c.id, "10.1.1.5", None) is None
    assert {h.ip: h.server_name for h in r.hosts}["10.1.1.5"] is None
    assert session.query(InventoryEntry).count() == 0
