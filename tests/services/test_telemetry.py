from datetime import date

import pytest
from sqlalchemy import event

from nessus_report.db.models import Client, Host, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services.telemetry import STATUSES, build_overview_telemetry

CORRUPT = b"corrupt-if-decompressed"


@pytest.fixture
def session(tmp_path):
    e = make_engine(tmp_path / "t.db")
    init_db(e)
    with SessionLocal(bind=e) as s:
        yield s
    e.dispose()


def _req(s, client, status="generated", ticket="T-1"):
    r = Request(client_id=client.id, kind="new", ticket_no=ticket, requester="a", assessor="b",
                report_date=date(2026, 1, 1), status=status)
    s.add(r)
    s.flush()
    return r


def _host(s, req, name, sev):
    h = Host(request_id=req.id, name=name, ip=name, sev_counts=sev, data_gz=CORRUPT)
    s.add(h)
    s.flush()
    return h


def test_empty_db_returns_zeroed_telemetry(session):
    t = build_overview_telemetry(session)
    assert all(v == 0 for v in t["kpis"].values())
    assert set(t["kpis"]) == {"total_requests", "active_queue", "completed_requests", "total_hosts",
                              "critical", "high", "medium", "risk_index"}
    assert t["clients"] == [] and t["nodes"] == []
    assert t["filters"]["clients"] == []
    assert t["filters"]["statuses"] == list(STATUSES)


def test_telemetry_aggregates_without_loading_data_gz(session):
    a = Client(name="A", brand_color="#112233")
    b = Client(name="B")
    session.add_all([a, b])
    session.flush()
    r1 = _req(session, a, "generated", "T-A")
    r2 = _req(session, b, "generating", "T-B")
    _req(session, b, "imported", "T-empty")  # zero hosts
    sev = {"4": 2, "3": 1, "2": 3}
    _host(session, r1, "10.0.0.1", sev)
    _host(session, r1, "10.0.0.2", None)  # legacy host
    _host(session, r2, "10.0.0.3", {"4": 0, "3": 0, "2": 0})
    session.commit()

    t = build_overview_telemetry(session)
    k = t["kpis"]
    assert (k["critical"], k["high"], k["medium"]) == (2, 1, 3)
    assert k["total_requests"] == 3 and k["total_hosts"] == 3
    assert k["active_queue"] == 1 and k["completed_requests"] == 1
    assert 0 < k["risk_index"] <= 100
    by_name = {c["name"]: c for c in t["clients"]}
    assert by_name["B"]["request_count"] == 2 and by_name["B"]["host_count"] == 1
    assert by_name["A"]["brand_color"] == "#112233" and by_name["A"]["critical"] == 2
    node = t["nodes"][0]
    assert node["ip"] == "10.0.0.1" and node["critical"] == 2 and node["ticket_no"] == "T-A"
    assert set(node) == {"host_id", "request_id", "ticket_no", "client_id", "client_name",
                         "brand_color", "status", "kind", "ip", "label", "os", "critical", "high",
                         "medium", "validation_ok", "fqdn"}

    capped = build_overview_telemetry(session, max_nodes=2)
    assert len(capped["nodes"]) == 2
    assert capped["kpis"] == k


def test_node_fqdn_is_separate_from_label(session):
    a = Client(name="A")
    session.add(a)
    session.flush()
    r = _req(session, a)
    h = _host(session, r, "10.0.0.9", {"4": 1, "3": 0, "2": 0})
    h.server_name = "srv-a"
    h.fqdn = "a.example.com"
    session.commit()

    node = build_overview_telemetry(session)["nodes"][0]
    assert node["fqdn"] == "a.example.com"
    assert node["label"] == "srv-a"


def test_risk_index_is_bounded(session):
    c = Client(name="X")
    session.add(c)
    session.flush()
    r = _req(session, c)
    _host(session, r, "10.9.9.9", {"4": 5000, "3": 5000, "2": 5000})
    session.commit()
    assert build_overview_telemetry(session)["kpis"]["risk_index"] == 100


def test_filter_by_client_and_status(session):
    a, b = Client(name="A"), Client(name="B")
    session.add_all([a, b])
    session.flush()
    _host(session, _req(session, a, "generated"), "1.1.1.1", {"4": 1})
    _host(session, _req(session, a, "imported"), "1.1.1.2", {"4": 4})
    _host(session, _req(session, b, "generated"), "1.1.1.3", {"4": 8})
    session.commit()
    t = build_overview_telemetry(session, client_id=a.id, status="generated")
    assert [n["ip"] for n in t["nodes"]] == ["1.1.1.1"]
    assert t["kpis"]["critical"] == 1 and t["kpis"]["total_requests"] == 1
    assert [c["name"] for c in t["clients"]] == ["A"]
    assert len(t["filters"]["clients"]) == 2  # filter options stay complete


def test_statuses_match_web_labels():
    from nessus_report.web.routes.requests import STATUS_LABELS
    assert set(STATUSES) == set(STATUS_LABELS)


def test_telemetry_sql_never_touches_data_gz(session):
    c = Client(name="A")
    session.add(c)
    session.flush()
    _host(session, _req(session, c), "10.0.0.1", {"4": 1})
    session.commit()
    statements = []
    engine = session.get_bind()

    def capture(conn, cursor, statement, *a):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", capture)
    try:
        build_overview_telemetry(session)
        build_overview_telemetry(session, client_id=c.id, status="generated")
    finally:
        event.remove(engine, "before_cursor_execute", capture)
    assert statements
    assert not any("data_gz" in st for st in statements)
