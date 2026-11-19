import json
from datetime import date, datetime, timezone

import httpx
import pytest

from nessus_report.config import Settings
from nessus_report.db.models import Client, Request
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.integrations.nessus import (
    FolderInfo,
    NessusAuthError,
    NessusClient,
    NessusError,
    NessusExportError,
    ScanInfo,
    generate_api_keys,
)
from nessus_report.integrations.watcher import watch_once

KEY_HDR = "accessKey=AK; secretKey=SK"


def make_client(handler):
    return NessusClient("https://nessus:8834", "AK", "SK", transport=httpx.MockTransport(handler))


def test_list_scans_and_header():
    seen = {}

    def handler(req):
        seen["h"] = req.headers["X-ApiKeys"]
        return httpx.Response(200, json={"scans": [
            {"id": 42, "name": "Example scan", "status": "completed", "folder_id": 3,
             "last_modification_date": 1794279373}]})

    scans = make_client(handler).list_scans()
    assert seen["h"] == KEY_HDR
    assert scans[0].id == 42 and scans[0].status == "completed" and scans[0].folder_id == 3
    assert scans[0].last_modified == datetime.fromtimestamp(1794279373, tz=timezone.utc)
    assert scans[0].last_modified.tzinfo is not None


def test_list_scans_null():
    assert make_client(lambda r: httpx.Response(200, json={"scans": None})).list_scans() == []


def test_http_error_hides_keys():
    c = make_client(lambda r: httpx.Response(401, json={"error": "no"}))
    with pytest.raises(NessusError) as e:
        c.list_scans()
    assert "AK" not in str(e.value) and "SK" not in str(e.value)


def _export_handler(statuses, body=b"<xml/>" * 1000):
    it = iter(statuses)
    calls = []

    def handler(req):
        calls.append((req.method, req.url.path))
        if req.method == "POST":
            assert json.loads(req.content) == {"format": "nessus"}
            return httpx.Response(200, json={"token": "t", "file": 55})
        if req.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": next(it)})
        if req.url.path.endswith("/download"):
            return httpx.Response(200, content=body)
        return httpx.Response(404)

    return handler, calls, body


def test_export_polls_then_downloads(tmp_path):
    handler, calls, body = _export_handler(["loading", "loading", "ready"])
    dest = tmp_path / "7.nessus.part"
    out = make_client(handler).export_nessus(9, dest, poll=0, timeout=10)
    assert out == dest and dest.read_bytes() == body
    assert sum(1 for m, p in calls if p.endswith("/status")) == 3


def test_export_error_status(tmp_path):
    handler, _, _ = _export_handler(["loading", "error"])
    with pytest.raises(NessusExportError):
        make_client(handler).export_nessus(9, tmp_path / "x", poll=0, timeout=10)


def test_export_timeout(tmp_path):
    handler, _, _ = _export_handler(["loading"] * 1000)
    with pytest.raises(NessusExportError, match="timed out"):
        make_client(handler).export_nessus(9, tmp_path / "x", poll=0, timeout=0)


def test_export_missing_file_error(tmp_path):
    def handler(req):
        if req.method == "POST":
            return httpx.Response(200, json={"token": "t", "file": 1})
        return httpx.Response(200, json={"error": "The requested file was not found."})

    with pytest.raises(NessusExportError):
        make_client(handler).export_nessus(9, tmp_path / "x", poll=0, timeout=10)


def test_list_folders():
    c = make_client(lambda r: httpx.Response(200, json={"folders": [{"id": 3, "name": "My Scans"}]}))
    assert c.list_folders() == [FolderInfo(3, "My Scans")]


def test_scan_history_newest_first():
    def handler(req):
        assert req.url.path == "/scans/9"
        return httpx.Response(200, json={"info": {}, "history": [
            {"history_id": 1, "status": "completed", "last_modification_date": 1000},
            {"history_id": 2, "status": "completed", "last_modification_date": 2000},
        ]})

    runs = make_client(handler).scan_history(9)
    assert [r.history_id for r in runs] == [2, 1]
    assert runs[0].finished == datetime.fromtimestamp(2000, tz=timezone.utc)
    assert runs[0].status == "completed"


def test_scan_history_missing():
    assert make_client(lambda r: httpx.Response(200, json={"history": None})).scan_history(9) == []


def test_export_with_history_id(tmp_path):
    def handler(req):
        if req.method == "POST":
            assert req.url.params["history_id"] == "77"
            return httpx.Response(200, json={"token": "t", "file": 1})
        if req.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "ready"})
        return httpx.Response(200, content=b"X")

    dest = tmp_path / "h.nessus"
    make_client(handler).export_nessus(9, dest, poll=0, timeout=5, history_id=77)
    assert dest.read_bytes() == b"X"


def _keys_handler(calls, keys_body=None):
    def handler(req):
        calls.append((req.method, req.url.path))
        if req.method == "POST" and req.url.path == "/session":
            assert json.loads(req.content) == {"username": "u", "password": "p"}
            return httpx.Response(200, json={"token": "T"})
        if req.method == "PUT" and req.url.path == "/session/keys":
            assert req.headers["X-Cookie"] == "token=T"
            return httpx.Response(200, json=keys_body if keys_body is not None
                                  else {"accessKey": "A", "secretKey": "S"})
        if req.method == "DELETE" and req.url.path == "/session":
            assert req.headers["X-Cookie"] == "token=T"
            return httpx.Response(200, json={})
        return httpx.Response(404)

    return handler


def test_generate_api_keys():
    calls = []
    out = generate_api_keys("https://nessus:8834", "u", "p",
                            transport=httpx.MockTransport(_keys_handler(calls)))
    assert out == ("A", "S")
    assert ("DELETE", "/session") in calls


@pytest.mark.parametrize("status", [401, 403])
def test_generate_api_keys_rejected(status):
    def handler(req):
        return httpx.Response(status, json={"error": "tok-XYZ s3cr3t-pw"})

    with pytest.raises(NessusAuthError) as e:
        generate_api_keys("https://nessus:8834", "u", "s3cr3t-pw",
                          transport=httpx.MockTransport(handler))
    assert str(e.value) == "Nessus rejected the username or password."
    assert "s3cr3t-pw" not in str(e.value) and "tok-XYZ" not in str(e.value)


def test_generate_api_keys_missing_keys():
    calls = []
    with pytest.raises(NessusError) as e:
        generate_api_keys("https://nessus:8834", "u", "p",
                          transport=httpx.MockTransport(_keys_handler(calls, keys_body={})))
    assert str(e.value) == "Nessus did not return API keys."
    assert ("DELETE", "/session") in calls


# ---- watcher ----

@pytest.fixture
def session(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    with SessionLocal(bind=engine) as s:
        yield s
    engine.dispose()


def _req(session, client_id, scan_id, status="waiting_scan"):
    r = Request(client_id=client_id, kind="new", ticket_no="T", requester="a", assessor="b",
                report_date=date(2026, 1, 1), status=status, nessus_scan_id=scan_id)
    session.add(r)
    session.commit()
    return r


def _setup(session):
    c = Client(name="Acme")
    session.add(c)
    session.flush()
    return c


def _watch_client(scans, fail_scan=None):
    def handler(req):
        p = req.url.path
        if p == "/scans":
            return httpx.Response(200, json={"scans": scans})
        if req.method == "POST":
            sid = p.split("/")[2]
            if sid == str(fail_scan):
                return httpx.Response(200, json={"token": "t", "file": 1})
            return httpx.Response(200, json={"token": "t", "file": 1})
        if p.endswith("/status"):
            if p.split("/")[2] == str(fail_scan):
                return httpx.Response(200, json={"status": "error"})
            return httpx.Response(200, json={"status": "ready"})
        if p.endswith("/download"):
            return httpx.Response(200, content=b"NESSUS")
        return httpx.Response(404)

    return make_client(handler)


def test_watch_once_ingests_only_completed(session, tmp_path, monkeypatch):
    c = _setup(session)
    done = _req(session, c.id, 1)
    running = _req(session, c.id, 2)
    nolink = _req(session, c.id, None)
    scans = [
        {"id": 1, "name": "a", "status": "completed", "folder_id": 3, "last_modification_date": 1},
        {"id": 2, "name": "b", "status": "running", "folder_id": 3, "last_modification_date": 1},
    ]
    calls = []

    def fake_ingest(s, rid, path, settings=None):
        calls.append((rid, path))

    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file", fake_ingest)
    settings = Settings(secret_key="x", data_dir=tmp_path)
    ids = watch_once(session, settings, _watch_client(scans), poll=0, timeout=5)
    assert ids == [done.id]
    final = tmp_path / "uploads" / f"{done.id}.nessus"
    assert calls == [(done.id, final)]
    assert final.read_bytes() == b"NESSUS"
    assert not (tmp_path / "uploads" / f"{done.id}.nessus.part").exists()
    session.refresh(done)
    assert done.nessus_path == str(final)
    session.refresh(running)
    assert running.status == "waiting_scan"
    assert nolink.status == "waiting_scan"


def test_watch_once_failure_isolated(session, tmp_path, monkeypatch):
    c = _setup(session)
    bad = _req(session, c.id, 1)
    good = _req(session, c.id, 2)
    scans = [
        {"id": 1, "name": "a", "status": "completed", "folder_id": 3, "last_modification_date": 1},
        {"id": 2, "name": "b", "status": "completed", "folder_id": 3, "last_modification_date": 1},
    ]
    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file", lambda *a, **k: None)
    settings = Settings(secret_key="x", data_dir=tmp_path)
    ids = watch_once(session, settings, _watch_client(scans, fail_scan=1), poll=0, timeout=5)
    assert ids == [good.id]
    session.refresh(bad)
    assert bad.status == "failed" and bad.error
    assert not (tmp_path / "uploads" / f"{bad.id}.nessus.part").exists()


def test_watch_once_unexpected_error_is_generic(session, tmp_path, monkeypatch):
    from nessus_report.services.ingest import IMPORT_FAILED

    c = _setup(session)
    r = _req(session, c.id, 1)
    scans = [{"id": 1, "name": "a", "status": "completed", "folder_id": 3,
              "last_modification_date": 1}]

    def boom(*a, **k):
        raise RuntimeError("C:/internal/path secret")

    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file", boom)
    settings = Settings(secret_key="x", data_dir=tmp_path)
    watch_once(session, settings, _watch_client(scans), poll=0, timeout=5)
    session.refresh(r)
    assert r.status == "failed" and r.error == IMPORT_FAILED


def test_watch_once_list_failure_does_not_raise(session, tmp_path):
    c = _setup(session)
    r = _req(session, c.id, 1)
    settings = Settings(secret_key="x", data_dir=tmp_path)
    ids = watch_once(session, settings, make_client(lambda q: httpx.Response(500)), poll=0)
    assert ids == []
    session.refresh(r)
    assert r.status == "waiting_scan"


def test_watch_once_dead_scan_fails_request(session, tmp_path):
    c = _setup(session)
    reqs = {st: _req(session, c.id, i) for i, st in enumerate(["canceled", "aborted", "empty"], 1)}
    paused = _req(session, c.id, 10)
    scans = [
        {"id": i, "name": "x", "status": st, "folder_id": 3, "last_modification_date": 1}
        for i, st in enumerate(["canceled", "aborted", "empty"], 1)
    ] + [{"id": 10, "name": "p", "status": "paused", "folder_id": 3, "last_modification_date": 1}]
    settings = Settings(secret_key="x", data_dir=tmp_path)
    assert watch_once(session, settings, _watch_client(scans), poll=0) == []
    for st, r in reqs.items():
        session.refresh(r)
        assert r.status == "failed" and f"'{st}'" in r.error
    session.refresh(paused)
    assert paused.status == "waiting_scan"


def test_watch_once_skips_already_claimed(session, tmp_path, monkeypatch):
    c = _setup(session)
    r = _req(session, c.id, 1, status="importing")
    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file",
                        lambda *a, **k: pytest.fail("must not ingest"))
    settings = Settings(secret_key="x", data_dir=tmp_path)
    scans = [{"id": 1, "name": "a", "status": "completed", "folder_id": 3,
              "last_modification_date": 1}]
    assert watch_once(session, settings, _watch_client(scans), poll=0) == []
    session.refresh(r)
    assert r.status == "importing"


def test_watch_once_claim_lost_race(session, tmp_path, monkeypatch):
    c = _setup(session)
    r = _req(session, c.id, 1)
    scans = [{"id": 1, "name": "a", "status": "completed", "folder_id": 3,
              "last_modification_date": 1}]
    client = _watch_client(scans)
    orig = client.list_scans

    def list_then_steal():
        out = orig()
        session.execute(Request.__table__.update().values(status="importing"))
        session.commit()
        return out

    client.list_scans = list_then_steal
    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file",
                        lambda *a, **k: pytest.fail("must not ingest"))
    settings = Settings(secret_key="x", data_dir=tmp_path)
    assert watch_once(session, settings, client, poll=0) == []
    assert not (tmp_path / "uploads" / f"{r.id}.nessus.part").exists()


def test_list_scans_malformed():
    c = make_client(lambda r: httpx.Response(200, json={"scans": [{"name": "no id"}]}))
    with pytest.raises(NessusError):
        c.list_scans()


def test_context_manager_closes():
    with make_client(lambda r: httpx.Response(200, json={"scans": None})) as c:
        assert c.list_scans() == []
    assert c._client.is_closed


def test_download_5xx_leaves_no_partial(tmp_path):
    def handler(req):
        if req.method == "POST":
            return httpx.Response(200, json={"token": "t", "file": 1})
        if req.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "ready"})
        return httpx.Response(503)

    dest = tmp_path / "1.nessus.part"
    dest.write_bytes(b"stale")
    with pytest.raises(NessusExportError):
        make_client(handler).export_nessus(1, dest, poll=0, timeout=5)
    assert not dest.exists()


class _RecordingClient:
    def __init__(self, scans):
        self._scans = scans
        self.exports = []

    def list_scans(self):
        return [ScanInfo(s["id"], "n", s["status"], 1, datetime.now(timezone.utc))
                for s in self._scans]

    def export_nessus(self, scan_id, dest, poll=5.0, timeout=1800, history_id=None):
        self.exports.append((scan_id, history_id))
        dest.write_bytes(b"NESSUS")


def test_watch_once_history_ignores_scan_status(session, tmp_path, monkeypatch):
    c = _setup(session)
    r = _req(session, c.id, 5)
    r.nessus_history_id = 77
    session.commit()
    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file",
                        lambda *a, **k: None)
    client = _RecordingClient([{"id": 5, "status": "running"}])
    settings = Settings(secret_key="x", data_dir=tmp_path)
    assert watch_once(session, settings, client, poll=0, timeout=5) == [r.id]
    assert client.exports == [(5, 77)]


def test_watch_once_without_history_still_waits(session, tmp_path, monkeypatch):
    c = _setup(session)
    r = _req(session, c.id, 5)
    monkeypatch.setattr("nessus_report.integrations.watcher.ingest_file",
                        lambda *a, **k: None)
    client = _RecordingClient([{"id": 5, "status": "running"}])
    settings = Settings(secret_key="x", data_dir=tmp_path)
    assert watch_once(session, settings, client, poll=0, timeout=5) == []
    assert client.exports == []
    session.refresh(r)
    assert r.status == "waiting_scan"
