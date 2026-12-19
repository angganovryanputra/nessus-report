from datetime import date

import pytest

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, InventoryEntry, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services.ingest import IMPORT_FAILED, ingest_file


@pytest.fixture
def session(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    with SessionLocal(bind=engine) as s:
        yield s
    engine.dispose()


def _req(session, path):
    c = Client(name="Acme")
    session.add(c)
    session.flush()
    r = Request(client_id=c.id, kind="new", ticket_no="T", requester="a", assessor="b",
                report_date=date(2026, 1, 1), status="waiting_scan", nessus_path=str(path))
    session.add(r)
    session.commit()
    return c, r


def _hosts():
    item = {"plugin_id": 10, "plugin_name": "P", "family": "F", "severity": 3, "port": 443}
    return [
        {"name": "10.0.0.1", "props": {"host-ip": "10.0.0.1", "host-fqdn": "a.local",
                                        "operating-system": "Linux",
                                        "HOST_START": "Mon Jan  5 10:00:00 2026"}, "items": [item]},
        {"name": "10.0.0.2", "props": {"host-ip": "10.0.0.2",
                                        "HOST_START": "Mon Jan  5 09:00:00 2026"}, "items": [item]},
    ]


def _settings(auto):
    return Settings(secret_key="x", auto_delete_nessus=auto)


def test_ingest_deletes_file_when_auto(session, write_nessus):
    p = write_nessus(_hosts())
    c, r = _req(session, p)
    session.add(InventoryEntry(client_id=c.id, ip="10.0.0.1", server_name="Inv"))
    session.commit()
    res = ingest_file(session, r.id, p, settings=_settings(True))
    assert res.hosts == 2 and res.failed == []
    session.refresh(r)
    assert r.status == "imported" and r.nessus_path is None and not p.exists()
    assert r.scan_start is not None and r.scan_start.hour == 9
    hosts = {h.ip: h for h in r.hosts}
    assert all(h.validation_ok for h in hosts.values())
    assert hosts["10.0.0.1"].server_name == "Inv"  # inventory beats fqdn
    assert hosts["10.0.0.1"].fqdn == "a.local" and hosts["10.0.0.1"].os == "Linux"
    assert hosts["10.0.0.2"].server_name is None
    assert hosts["10.0.0.1"].load().ip == "10.0.0.1"


def test_ingest_keeps_file_when_off(session, write_nessus):
    p = write_nessus(_hosts())
    _, r = _req(session, p)
    ingest_file(session, r.id, p, settings=_settings(False))
    session.refresh(r)
    assert r.status == "imported" and p.exists() and r.nessus_path == str(p)


def test_fqdn_fallback(session, write_nessus):
    p = write_nessus(_hosts())
    _, r = _req(session, p)
    ingest_file(session, r.id, p, settings=_settings(False))
    assert {h.ip: h.server_name for h in r.hosts}["10.0.0.1"] == "a.local"


def test_corrupt_xml_fails_and_keeps_file(session, tmp_path):
    p = tmp_path / "bad.nessus"
    p.write_text("<NessusClientData_v2><Report><ReportHost", encoding="utf-8")
    _, r = _req(session, p)
    res = ingest_file(session, r.id, p, settings=_settings(True))
    session.refresh(r)
    assert r.status == "failed" and r.error and "Traceback" not in r.error
    assert r.error.startswith("Invalid Nessus file: malformed XML")
    assert p.exists() and res.hosts == 0


def test_bad_severity_fails(session, write_nessus):
    h = _hosts()
    h[0]["items"] = [{"plugin_id": 1, "plugin_name": "P", "family": "F", "severity": "x"}]
    p = write_nessus(h)
    _, r = _req(session, p)
    ingest_file(session, r.id, p, settings=_settings(True))
    session.refresh(r)
    assert r.status == "failed" and r.error and p.exists()


def test_commit_failure_keeps_file(session, write_nessus, monkeypatch):
    p = write_nessus(_hosts())
    _, r = _req(session, p)
    real = session.commit
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 2:  # the final import commit
            raise RuntimeError("disk full")
        return real()

    monkeypatch.setattr(session, "commit", flaky)
    ingest_file(session, r.id, p, settings=_settings(True))
    monkeypatch.undo()
    session.refresh(r)
    assert p.exists() and r.status == "failed"
    assert r.error == IMPORT_FAILED and "disk full" not in r.error  # details go to the log
    assert session.query(Host).count() == 0


def test_unlink_failure_keeps_path(session, write_nessus, monkeypatch):
    from pathlib import Path
    p = write_nessus(_hosts())
    _, r = _req(session, p)

    def boom(self, missing_ok=False):
        raise PermissionError("locked")

    monkeypatch.setattr(Path, "unlink", boom)
    res = ingest_file(session, r.id, p, settings=_settings(True))
    monkeypatch.undo()
    session.refresh(r)
    assert res.hosts == 2 and r.status == "imported" and r.nessus_path == str(p) and p.exists()


def test_parse_phase_holds_no_write_lock(session, write_nessus, monkeypatch):
    """While hosts are parsed, another connection can still write (no lock is held)."""
    import sqlite3

    from nessus_report.services import ingest

    p = write_nessus(_hosts())
    _, r = _req(session, p)
    db = session.get_bind().url.database
    real = ingest.iter_hosts
    writable = []

    def probing(path):
        for hd in real(path):
            con = sqlite3.connect(db, timeout=0)
            try:
                con.execute("BEGIN IMMEDIATE")  # fails at once if a write lock is held
                con.execute("ROLLBACK")
                writable.append(True)
            except sqlite3.OperationalError:
                writable.append(False)
            finally:
                con.close()
            yield hd

    monkeypatch.setattr(ingest, "iter_hosts", probing)
    res = ingest_file(session, r.id, p, settings=_settings(False))
    assert res.hosts == 2 and writable == [True, True]
    session.refresh(r)
    assert r.status == "imported" and len(r.hosts) == 2


def test_parse_failure_midway_keeps_previous_hosts(session, write_nessus, monkeypatch):
    """All-or-nothing: an error on a later host leaves the earlier import untouched."""
    from nessus_report.services import ingest

    p = write_nessus(_hosts())
    _, r = _req(session, p)
    ingest_file(session, r.id, p, settings=_settings(False))
    real = ingest.iter_hosts

    def broken(path):
        it = real(path)
        yield next(it)
        raise ValueError("secret detail")

    monkeypatch.setattr(ingest, "iter_hosts", broken)
    ingest_file(session, r.id, p, settings=_settings(True))
    session.refresh(r)
    assert r.status == "failed" and r.error == IMPORT_FAILED and p.exists()
    assert session.query(Host).filter_by(request_id=r.id).count() == 2


def test_ip_normalised_for_inventory_prefill(session, write_nessus):
    h = _hosts()
    h[0]["props"]["host-ip"] = "2001:0db8::0001"
    p = write_nessus(h)
    c, r = _req(session, p)
    session.add(InventoryEntry(client_id=c.id, ip="2001:db8::1", server_name="V6"))
    session.commit()
    ingest_file(session, r.id, p, settings=_settings(False))
    assert {h.name: h.server_name for h in r.hosts}["10.0.0.1"] == "V6"


def test_ingest_stores_sev_counts(session, write_nessus):
    def item(pid, sev):
        return {"plugin_id": pid, "plugin_name": f"P{pid}", "family": "F", "severity": sev, "port": 443}
    hosts = [{"name": "10.0.0.1", "props": {"host-ip": "10.0.0.1",
                                            "HOST_START": "Mon Jan  5 10:00:00 2026"},
              "items": [item(1, 4), item(2, 3), item(3, 3), item(4, 0)]}]
    p = write_nessus(hosts)
    _, r = _req(session, p)
    ingest_file(session, r.id, p, settings=_settings(False))
    session.refresh(r)
    assert r.hosts[0].sev_counts == {"4": 1, "3": 2, "2": 0}


def test_ingest_without_hosts_fails_clearly(session, tmp_path):
    p = tmp_path / "empty.nessus"
    p.write_text('<NessusClientData_v2><Report name="r"></Report></NessusClientData_v2>', encoding="utf-8")
    _c, r = _req(session, p)
    res = ingest_file(session, r.id, p, _settings(False))
    session.refresh(r)
    assert res.hosts == 0
    assert r.status == "failed"
    assert "no scanned hosts" in r.error
