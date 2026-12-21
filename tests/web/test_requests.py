import asyncio
import re
from pathlib import Path

import pytest
from sqlalchemy import select
from webhelpers import KEY, csrf

from nessus_report.config import Settings
from nessus_report.db.models import Client, Host, InventoryEntry, Report, Request
from nessus_report.integrations.nessus import FolderInfo, RunInfo, ScanInfo
from nessus_report.web.routes import requests as requests_module
from nessus_report.worker.runner import WorkerPool


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key=KEY, data_dir=tmp_path / "data", workers=1,
                    auto_delete_nessus=False, max_upload_mb=5)


def _db(app):
    return app.state.session_factory()


ITEM = {"plugin_id": 10, "plugin_name": "P", "family": "F", "severity": 3, "port": 443,
        "description": "d", "solution": "s"}


def _hosts(*last_octets):
    return [{"name": f"10.0.0.{i}", "props": {"host-ip": f"10.0.0.{i}", "operating-system": "Linux",
                                              "host-fqdn": f"h{i}.example.com",
                                              "HOST_START": "Mon Jan  5 10:00:00 2026"},
             "items": [ITEM]} for i in last_octets]


def _make_client(app, name="Acme") -> int:
    with _db(app) as s:
        c = Client(name=name)
        s.add(c)
        s.commit()
        return c.id


def _form(client_id, **over):
    data = {"kind": "new", "client_id": str(client_id), "ticket_no": "T-1", "requester": "Ann",
            "assessor": "Bob", "report_date": "2026-11-10", "classification": "Confidential",
            "cover": "", "source": "upload"}
    data.update(over)
    return data


def _create(c, client_id, content: bytes | None, filename="scan.nessus", **over):
    data = _form(client_id, **over)
    data["csrf_token"] = csrf(c, "/requests/new")
    files = {"nessus_file": (filename, content, "application/octet-stream")} if content is not None else None
    return c.post("/requests", data=data, files=files)


def _rid(r) -> int:
    assert r.status_code == 303, r.text
    m = re.fullmatch(r"/requests/(\d+)", r.headers["location"])
    assert m, r.headers["location"]
    return int(m.group(1))


@pytest.fixture
def imported(admin, app, write_nessus):
    """(request id, client id) for an uploaded and imported two-host request."""
    cid = _make_client(app)
    content = write_nessus(_hosts(1, 2)).read_bytes()
    rid = _rid(_create(admin, cid, content))
    return rid, cid


def _hosts_of(app, rid):
    with _db(app) as s:
        return list(s.scalars(select(Host).where(Host.request_id == rid).order_by(Host.id)))


def _host_form(admin, rid, names: dict, selected: set, **extra):
    hosts = _hosts_of(admin.app, rid)
    data = {"csrf_token": csrf(admin, f"/requests/{rid}"),
            "host_id": [str(h.id) for h in hosts],
            "server_name": [names.get(h.ip, h.server_name or "") for h in hosts],
            "selected": [str(h.id) for h in hosts if h.ip in selected]}
    data.update(extra)
    return data


# --- upload / import ----------------------------------------------------------

def test_upload_imports_and_lists_hosts(admin, app, imported, settings):
    rid, _ = imported
    with _db(app) as s:
        req = s.get(Request, rid)
        assert req.status == "imported", req.error
        assert req.source_filename == "scan.nessus"
        assert Path(req.nessus_path) == settings.data_dir / "uploads" / f"{rid}.nessus"
        assert Path(req.nessus_path).is_file()
    assert not list((settings.data_dir / "uploads").glob("*.part"))
    page = admin.get(f"/requests/{rid}").text
    assert "10.0.0.1" in page and "10.0.0.2" in page and "h1.example.com" in page


def test_upload_rejects_wrong_extension_and_non_xml(admin, app):
    cid = _make_client(app)
    assert _create(admin, cid, b"<?xml version='1.0'?><x/>", filename="scan.txt").status_code == 400
    r = _create(admin, cid, b"MZ\x90\x00 not xml", filename="scan.nessus")
    assert r.status_code == 400
    assert "Nessus" in r.text
    assert _create(admin, cid, None).status_code == 400
    with _db(app) as s:
        assert s.scalar(select(Request.id)) is None


def test_invalid_nessus_marks_request_failed(admin, app):
    cid = _make_client(app)
    rid = _rid(_create(admin, cid, b"<?xml version='1.0'?><NessusClientData_v2><oops"))
    with _db(app) as s:
        req = s.get(Request, rid)
        assert req.status == "failed" and req.error
    assert req.error in admin.get(f"/requests/{rid}").text


def test_upload_body_limit_is_registered(app, settings):
    cap = settings.max_upload_mb * 1024 * 1024
    assert app.state.body_limits.for_path("/requests") == cap
    assert app.state.body_limits.for_path("/requests/7/upload") == cap
    assert app.state.body_limits.for_path("/requests/7/hosts") == 1024 * 1024


def test_reupload_into_failed_request(admin, app, write_nessus):
    cid = _make_client(app)
    rid = _rid(_create(admin, cid, b"<?xml version='1.0'?><NessusClientData_v2><oops"))
    content = write_nessus(_hosts(3)).read_bytes()
    r = admin.post(f"/requests/{rid}/upload", data={"csrf_token": csrf(admin, f"/requests/{rid}")},
                   files={"nessus_file": ("again.nessus", content, "application/octet-stream")})
    assert r.status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid).status == "imported"
    assert [h.ip for h in _hosts_of(app, rid)] == ["10.0.0.3"]


def test_requires_login(client):
    assert client.get("/").status_code == 303
    assert client.get("/requests/new").status_code == 303
    assert client.get("/storage").status_code == 303


# --- form validation ----------------------------------------------------------

def test_missing_fields_rejected(admin, app):
    cid = _make_client(app)
    r = _create(admin, cid, b"<?xml version='1.0'?>", ticket_no="  ")
    assert r.status_code == 400
    r = _create(admin, cid, b"<?xml version='1.0'?>", report_date="not-a-date")
    assert r.status_code == 400
    r = _create(admin, 9999, b"<?xml version='1.0'?>")
    assert r.status_code == 400


def test_retest_parent_must_be_same_client(admin, app, imported, write_nessus):
    rid, cid = imported
    other = _make_client(app, "Other")
    content = write_nessus(_hosts(1)).read_bytes()
    r = _create(admin, other, content, kind="retest", parent_id=str(rid))
    assert r.status_code == 400
    assert "same client" in r.text
    assert _create(admin, cid, content, kind="retest").status_code == 400  # no parent
    child = _rid(_create(admin, cid, content, kind="retest", parent_id=str(rid)))
    with _db(app) as s:
        req = s.get(Request, child)
        assert req.kind == "retest" and req.parent_id == rid and req.status == "imported"


def test_retest_parent_must_be_imported(admin, app, write_nessus):
    cid = _make_client(app)
    bad = _rid(_create(admin, cid, b"<?xml version='1.0'?><NessusClientData_v2><oops"))
    content = write_nessus(_hosts(1)).read_bytes()
    assert _create(admin, cid, content, kind="retest", parent_id=str(bad)).status_code == 400


def test_retest_shows_not_scanned_hosts(admin, app, imported, write_nessus):
    rid, cid = imported
    content = write_nessus(_hosts(1)).read_bytes()
    child = _rid(_create(admin, cid, content, kind="retest", parent_id=str(rid)))
    page = admin.get(f"/requests/{child}").text
    assert "Not scanned in retest" in page
    assert "10.0.0.2" in page


def test_nessus_scan_source(admin, app, settings, monkeypatch):
    cid = _make_client(app)
    # Not configured: the scan option is refused.
    r = admin.post("/requests", data={**_form(cid, source="scan", nessus_scan_id="5"),
                                      "csrf_token": csrf(admin, "/requests/new")})
    assert r.status_code == 400

    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"

    class FakeNessus:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *e): pass
        def list_folders(self):
            return []
        def list_scans(self):
            from datetime import datetime, timezone
            return [ScanInfo(5, "Weekly <scan>", "completed", 1, datetime.now(timezone.utc))]

    monkeypatch.setattr("nessus_report.services.nessus_conn.NessusClient", FakeNessus)
    monkeypatch.setattr(requests_module, "run_import_pass", lambda f, st: None)
    page = admin.get("/requests/new").text
    assert "Weekly &lt;scan&gt;" in page
    rid = _rid(admin.post("/requests", data={**_form(cid, source="scan", nessus_scan_id="5"),
                                             "csrf_token": csrf(admin, "/requests/new")}))
    with _db(app) as s:
        req = s.get(Request, rid)
        assert req.status == "waiting_scan" and req.nessus_scan_id == 5


def test_edit_metadata(admin, app, imported):
    rid, _ = imported
    token = csrf(admin, f"/requests/{rid}/edit")
    r = admin.post(f"/requests/{rid}", data={
        "csrf_token": token, "ticket_no": "T-2", "requester": "Cat", "assessor": "Dan",
        "report_date": "2026-12-01", "classification": "Internal", "cover": "B"})
    assert r.status_code == 303
    with _db(app) as s:
        req = s.get(Request, rid)
        assert (req.ticket_no, req.requester, req.assessor, req.cover, req.classification) == (
            "T-2", "Cat", "Dan", "B", "Internal")
        assert req.report_date.isoformat() == "2026-12-01"


# --- host review ----------------------------------------------------------------

def test_save_names_updates_hosts_and_inventory(admin, app, imported):
    rid, cid = imported
    data = _host_form(admin, rid, {"10.0.0.1": "WEB-01"}, {"10.0.0.1"}, action="save")
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    hosts = {h.ip: h for h in _hosts_of(app, rid)}
    assert hosts["10.0.0.1"].server_name == "WEB-01"
    assert hosts["10.0.0.1"].selected is True
    assert hosts["10.0.0.2"].selected is False
    with _db(app) as s:
        inv = {e.ip: e.server_name for e in s.scalars(
            select(InventoryEntry).where(InventoryEntry.client_id == cid))}
    assert inv["10.0.0.1"] == "WEB-01"


def test_mismatched_host_arrays_rejected(admin, app, imported):
    rid, _ = imported
    data = _host_form(admin, rid, {}, set(), action="save")
    data["server_name"] = data["server_name"][:1]
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 400


def test_bulk_paste_names(admin, app, imported):
    rid, _ = imported
    r = admin.post(f"/requests/{rid}/names", data={
        "csrf_token": csrf(admin, f"/requests/{rid}"), "bulk": "10.0.0.2\tDB-02\n10.0.0.9,X"})
    assert r.status_code == 303
    hosts = {h.ip: h.server_name for h in _hosts_of(app, rid)}
    assert hosts["10.0.0.2"] == "DB-02"


def test_validation_errors_shown_per_host(admin, app, imported):
    rid, _ = imported
    with _db(app) as s:
        h = s.scalars(select(Host).where(Host.request_id == rid)).first()
        h.validation_ok = False
        h.validation_errors = ["Severity 3: XML has 2, DB has 1"]
        s.commit()
    page = admin.get(f"/requests/{rid}").text
    assert "Severity 3: XML has 2, DB has 1" in page


def test_large_host_table_has_one_form(admin, app, write_nessus):
    cid = _make_client(app)
    content = write_nessus(_hosts(*range(1, 178))).read_bytes()
    rid = _rid(_create(admin, cid, content))
    page = admin.get(f"/requests/{rid}").text
    assert page.count('name="server_name"') == 177
    assert page.count(f'action="/requests/{rid}/hosts"') == 1


# --- generate / download --------------------------------------------------------

def _run_workers(app, settings):
    async def run():
        pool = WorkerPool(settings, app.state.session_factory)
        await pool.start()
        try:
            await pool.wait_idle(timeout=180)
        finally:
            await pool.stop()
    asyncio.run(run())


def test_generate_and_download(admin, app, imported, settings):
    rid, _ = imported
    data = _host_form(admin, rid, {"10.0.0.1": "WEB-01"}, {"10.0.0.1", "10.0.0.2"}, action="generate")
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid).status == "generating"
        assert [r.status for r in s.scalars(select(Report))] == ["pending", "pending"]
    st = admin.get(f"/requests/{rid}/status").json()
    assert st["status"] == "generating" and st["pending"] == 2 and st["busy"] is True

    _run_workers(app, settings)

    st = admin.get(f"/requests/{rid}/status").json()
    assert st["status"] == "generated" and st["done"] == 2 and st["busy"] is False
    with _db(app) as s:
        rep = s.scalars(select(Report).join(Host).where(Host.ip == "10.0.0.1")).one()
    r = admin.get(f"/reports/{rep.id}/download")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith("attachment")
    assert "10.0.0.1_WEB-01.pdf" in r.headers["content-disposition"]
    assert r.content.startswith(b"%PDF")
    page = admin.get(f"/requests/{rid}").text
    assert f"/reports/{rep.id}/download" in page

    z = admin.get(f"/requests/{rid}/zip")
    assert z.status_code == 200
    assert z.headers["content-type"] == "application/zip"
    assert z.headers["content-disposition"].startswith("attachment")
    assert z.content.startswith(b"PK")

    # Regenerate one host
    with _db(app) as s:
        h2 = s.scalar(select(Host).where(Host.ip == "10.0.0.2"))
    data = _host_form(admin, rid, {}, {"10.0.0.1", "10.0.0.2"}, regenerate=str(h2.id))
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    with _db(app) as s:
        statuses = {r.host_id: r.status for r in s.scalars(select(Report))}
    assert statuses[h2.id] == "pending" and list(statuses.values()).count("done") == 1


def test_generate_nothing_selected_keeps_status(admin, app, imported):
    rid, _ = imported
    data = _host_form(admin, rid, {}, set(), action="generate")
    r = admin.post(f"/requests/{rid}/hosts", data=data)
    assert r.status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid).status == "imported"
    assert "No hosts" in admin.get(f"/requests/{rid}").text


def _fake_done_report(app, settings, rid, path: Path | None = None) -> int:
    with _db(app) as s:
        h = s.scalars(select(Host).where(Host.request_id == rid).order_by(Host.id)).first()
        if path is None:
            path = settings.data_dir / "output" / str(rid) / f"{h.ip}.pdf"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"%PDF-1.7 fake")
        rep = Report(host_id=h.id, kind="new", status="done", pdf_path=str(path), size=13)
        s.add(rep)
        s.get(Request, rid).status = "generated"
        s.commit()
        return rep.id


def test_download_refuses_paths_outside_output(admin, app, imported, settings):
    rid, _ = imported
    outside = settings.data_dir / "app.db"  # exists, but not under data_dir/output
    rep = _fake_done_report(app, settings, rid, outside)
    assert admin.get(f"/reports/{rep}/download").status_code == 404
    with _db(app) as s:
        s.get(Report, rep).pdf_path = str(settings.data_dir / "output" / ".." / "app.db")
        s.get(Request, rid).zip_path = str(outside)
        s.commit()
    assert admin.get(f"/reports/{rep}/download").status_code == 404
    assert admin.get("/files/../../etc/passwd").status_code == 404
    assert admin.get("/files/%2e%2e/%2e%2e/etc/passwd").status_code == 404
    assert admin.get("/reports/999/download").status_code == 404


def test_download_requires_login(client, app):
    assert client.get("/reports/1/download").status_code == 303


# --- storage --------------------------------------------------------------------

def test_delete_local_files_archives_and_keeps_hosts(admin, app, imported, settings):
    rid, _ = imported
    rep = _fake_done_report(app, settings, rid)
    with _db(app) as s:
        pdf = Path(s.get(Report, rep).pdf_path)
    assert "Delete local files" in admin.get(f"/requests/{rid}/delete-files").text
    r = admin.post(f"/requests/{rid}/delete-files",
                   data={"csrf_token": csrf(admin, f"/requests/{rid}/delete-files")})
    assert r.status_code == 303
    assert not pdf.exists()
    assert not (settings.data_dir / "uploads" / f"{rid}.nessus").exists()
    with _db(app) as s:
        assert s.get(Request, rid).status == "archived"
    page = admin.get(f"/requests/{rid}").text
    assert "10.0.0.1" in page and "10.0.0.2" in page and "Archived" in page


def test_delete_files_while_busy_is_friendly(admin, app, imported):
    rid, _ = imported
    with _db(app) as s:
        s.get(Request, rid).status = "generating"
        s.commit()
    r = admin.post(f"/requests/{rid}/delete-files",
                   data={"csrf_token": csrf(admin, f"/requests/{rid}")})
    assert r.status_code == 409
    assert "This request is still being processed. Try again when it finishes." in r.text


def test_delete_request_with_retests_needs_confirmation(admin, app, imported, write_nessus):
    rid, cid = imported
    child = _rid(_create(admin, cid, write_nessus(_hosts(1)).read_bytes(), kind="retest",
                         parent_id=str(rid)))
    page = admin.get(f"/requests/{rid}/delete").text
    assert "retest" in page.lower() and f"/requests/{child}" in page
    token = csrf(admin, f"/requests/{rid}/delete")
    r = admin.post(f"/requests/{rid}/delete", data={"csrf_token": token})
    assert r.status_code == 400
    with _db(app) as s:
        assert s.get(Request, rid) is not None
    r = admin.post(f"/requests/{rid}/delete", data={"csrf_token": token, "force": "true"})
    assert r.status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid) is None and s.get(Request, child) is None


def test_delete_busy_request_refused_even_with_force(admin, app, imported):
    rid, _ = imported
    with _db(app) as s:
        s.get(Request, rid).status = "importing"
        s.commit()
    r = admin.post(f"/requests/{rid}/delete",
                   data={"csrf_token": csrf(admin, f"/requests/{rid}"), "force": "true"})
    assert r.status_code == 409
    assert "still being processed" in r.text
    with _db(app) as s:
        assert s.get(Request, rid) is not None


def test_dashboard_lists_requests_and_disk_usage(admin, app, imported):
    rid, _ = imported
    r = admin.get("/")
    assert r.status_code == 200
    page = r.text
    assert "Acme" in page and "T-1" in page and f"/requests/{rid}" in page
    assert "<meter" in page


def test_dashboard_shows_times_in_display_zone(admin, app, imported):
    from datetime import datetime, timezone

    rid, _ = imported
    with _db(app) as s:
        s.get(Request, rid).created_at = datetime(2026, 11, 10, 23, 30, tzinfo=timezone.utc)
        s.commit()
    page = admin.get("/").text
    assert "11 Nov 2026 06:30 WIB" in page  # default DISPLAY_TZ Asia/Jakarta = UTC+7


def test_localtime_filter_and_invalid_zone():
    from datetime import datetime, timezone

    from nessus_report.web import templating
    from nessus_report.web.app import create_app

    try:
        templating.set_display_tz("UTC")
        assert templating.localtime(datetime(2026, 1, 2, 3, 4)) == "02 Jan 2026 03:04 UTC"
        templating.set_display_tz("Asia/Jakarta")
        dt = datetime(2026, 1, 1, 20, 0, tzinfo=timezone.utc)
        assert templating.localtime(dt, "%d %b %Y", label=False) == "02 Jan 2026"
        assert templating.localtime(None) == ""
        templating.set_display_tz("Europe/Amsterdam")
        assert templating.localtime(dt).endswith(" CET")
        with pytest.raises(ValueError, match="DISPLAY_TZ"):
            create_app(Settings(secret_key=KEY, display_tz="Mars/Base"))
    finally:
        templating.set_display_tz("Asia/Jakarta")


def test_storage_page_and_bulk_delete(admin, app, imported, settings):
    rid, _ = imported
    _fake_done_report(app, settings, rid)
    page = admin.get("/storage").text
    assert f"/requests/{rid}" in page and "<meter" in page
    r = admin.post("/storage/delete-files", data={"csrf_token": csrf(admin, "/storage"),
                                                  "request_id": [str(rid)]})
    assert r.status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid).status == "archived"
    assert f"/requests/{rid}\"" not in admin.get("/storage").text


def test_status_json(admin, app, imported):
    rid, _ = imported
    st = admin.get(f"/requests/{rid}/status").json()
    assert st == {"status": "imported", "label": "Ready to generate", "error": None,
                  "busy": False, "total": 0, "pending": 0, "running": 0, "done": 0, "failed": 0}
    assert admin.get("/requests/999/status").status_code == 404


# --- fix round 1 ------------------------------------------------------------------

def _inventory(app, cid) -> dict:
    with _db(app) as s:
        return {e.ip: e.server_name for e in s.scalars(
            select(InventoryEntry).where(InventoryEntry.client_id == cid))}


def test_stale_blank_row_does_not_delete_newer_inventory(admin, app, imported):
    rid, cid = imported  # host 10.0.0.1 has no inventory name: FQDN fallback only
    with _db(app) as s:
        h = s.scalar(select(Host).where(Host.request_id == rid, Host.ip == "10.0.0.1"))
        h.server_name = None  # stale old request: blank cell
        s.add(InventoryEntry(client_id=cid, ip="10.0.0.1", server_name="NEWER"))
        s.commit()
    data = _host_form(admin, rid, {}, {"10.0.0.1"}, action="save")
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    assert _inventory(app, cid)["10.0.0.1"] == "NEWER"


def test_unchanged_old_names_do_not_overwrite_newer_inventory(admin, app, imported):
    rid, cid = imported
    with _db(app) as s:
        h = s.scalar(select(Host).where(Host.request_id == rid, Host.ip == "10.0.0.1"))
        h.server_name = "OLD"
        s.add(InventoryEntry(client_id=cid, ip="10.0.0.1", server_name="NEWER"))
        s.commit()
    data = _host_form(admin, rid, {}, {"10.0.0.1"}, action="save")  # submits "OLD" unchanged
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    assert _inventory(app, cid)["10.0.0.1"] == "NEWER"


def test_fqdn_prefill_saved_unchanged_creates_no_inventory(admin, app, imported):
    rid, cid = imported
    assert {h.server_name for h in _hosts_of(app, rid)} == {"h1.example.com", "h2.example.com"}
    data = _host_form(admin, rid, {}, {"10.0.0.1", "10.0.0.2"}, action="save")
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    assert _inventory(app, cid) == {}


def test_blank_cell_clears_host_name_only(admin, app, imported):
    rid, cid = imported
    with _db(app) as s:
        s.add(InventoryEntry(client_id=cid, ip="10.0.0.2", server_name="KEEP"))
        s.commit()
    data = _host_form(admin, rid, {"10.0.0.2": ""}, {"10.0.0.2"}, action="save")
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    hosts = {h.ip: h.server_name for h in _hosts_of(app, rid)}
    assert hosts["10.0.0.2"] is None
    assert _inventory(app, cid) == {"10.0.0.2": "KEEP"}


def test_400_hosts_save(admin, app, write_nessus):
    cid = _make_client(app)
    content = write_nessus(_hosts(*range(1, 201)) + [
        {**h, "name": h["name"].replace("10.0.0.", "10.0.1."),
         "props": {**h["props"], "host-ip": h["props"]["host-ip"].replace("10.0.0.", "10.0.1.")}}
        for h in _hosts(*range(1, 201))]).read_bytes()
    rid = _rid(_create(admin, cid, content))
    hosts = _hosts_of(app, rid)
    assert len(hosts) == 400
    names = {h.ip: f"SRV-{i}" for i, h in enumerate(hosts)}
    data = _host_form(admin, rid, names, {h.ip for h in hosts}, action="save")
    r = admin.post(f"/requests/{rid}/hosts", data=data)
    assert r.status_code == 303, r.text[:300]
    assert {h.ip: h.server_name for h in _hosts_of(app, rid)} == names
    assert len(_inventory(app, cid)) == 400


def test_host_form_field_limit_is_sized(admin, app, imported):
    rid, _ = imported
    data = _host_form(admin, rid, {}, set(), action="save")
    data["junk"] = [str(i) for i in range(2 * 4 + 200)]
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 400


def test_generate_refused_while_generating(admin, app, imported):
    rid, _ = imported
    with _db(app) as s:
        s.get(Request, rid).status = "generating"
        s.commit()
    data = _host_form(admin, rid, {}, {"10.0.0.1", "10.0.0.2"}, action="generate")
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    with _db(app) as s:
        assert s.scalar(select(Report.id)) is None
    assert "already being generated" in admin.get(f"/requests/{rid}").text
    h = _hosts_of(app, rid)[0]
    data = _host_form(admin, rid, {}, {"10.0.0.1", "10.0.0.2"}, regenerate=str(h.id))
    assert admin.post(f"/requests/{rid}/hosts", data=data).status_code == 303
    with _db(app) as s:
        assert [r.host_id for r in s.scalars(select(Report))] == [h.id]


def test_cancelled_upload_marks_failed_and_cleans_part(app, admin, settings, monkeypatch):
    import io
    import threading
    from types import SimpleNamespace

    from fastapi import BackgroundTasks

    from nessus_report.web.routes import requests as routes

    dest = settings.data_dir / "uploads" / "x.nessus"
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(routes.UploadCancelled):
        routes._copy(io.BytesIO(b"<?xml" + b"x" * 3 * 1024 * 1024), dest, 10 * 1024 * 1024, cancel)
    assert not dest.exists() and not dest.with_name("x.nessus.part").exists()

    cid = _make_client(app)
    with _db(app) as s:
        from datetime import date
        req = Request(client_id=cid, kind="new", ticket_no="T", requester="a", assessor="b",
                      report_date=date(2026, 1, 1), status="importing")
        s.add(req)
        s.commit()

        async def boom(*a, **k):
            raise asyncio.CancelledError()
        monkeypatch.setattr(routes.asyncio, "to_thread", boom)
        upload = SimpleNamespace(file=io.BytesIO(b"<?xml"))
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(routes._store_upload(SimpleNamespace(app=app), s, req, upload, "a.nessus",
                                             BackgroundTasks()))
    with _db(app) as s:
        got = s.get(Request, req.id)
        assert got.status == "failed" and got.error


def test_tmp_dir_created_at_startup(admin, settings):
    assert (settings.data_dir / "tmp").is_dir()


class _PickerClient:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *e): pass
    def list_scans(self):
        from datetime import datetime, timezone
        return [ScanInfo(5, "Weekly Scan", "completed", 3, datetime.now(timezone.utc))]
    def list_folders(self):
        return [FolderInfo(3, "Prod")]
    def scan_history(self, scan_id):
        from datetime import datetime, timezone
        return [RunInfo(77, "completed", datetime(2026, 11, 10, 7, 0, tzinfo=timezone.utc))]


def _connect(settings, monkeypatch):
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"
    monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: _PickerClient())


def test_history_endpoint(admin, settings, monkeypatch):
    _connect(settings, monkeypatch)
    r = admin.get("/nessus/scans/5/history")
    assert r.status_code == 200
    run = r.json()["runs"][0]
    assert run["history_id"] == 77 and run["status"] == "completed"
    assert run["finished"].startswith("10 Nov 2026")


def test_history_endpoint_not_connected(admin):
    r = admin.get("/nessus/scans/5/history")
    assert r.status_code == 503
    assert r.json() == {"error": "Nessus is not connected."}


def test_form_lists_scans_with_folder_and_status_data(admin, settings, monkeypatch):
    _connect(settings, monkeypatch)
    page = admin.get("/requests/new").text
    assert 'data-folder="3"' in page
    assert 'data-status="completed"' in page
    assert 'data-search="weekly scan"' in page
    assert "Prod" in page and "All folders" in page


def test_create_scan_request_stores_history_and_kicks_import(admin, app, settings, monkeypatch):
    _connect(settings, monkeypatch)
    calls = []
    monkeypatch.setattr(requests_module, "run_import_pass", lambda f, s: calls.append((f, s)))
    cid = _make_client(app)
    rid = _rid(admin.post("/requests", data={
        **_form(cid, source="scan", nessus_scan_id="5", nessus_history_id="77"),
        "csrf_token": csrf(admin, "/requests/new")}))
    with _db(app) as s:
        assert s.get(Request, rid).nessus_history_id == 77
    assert len(calls) == 1


class _MixedRuns(_PickerClient):
    def scan_history(self, scan_id):
        from datetime import datetime, timezone
        t = datetime(2026, 11, 10, 7, 0, tzinfo=timezone.utc)
        return [RunInfo(78, "running", t), RunInfo(77, "completed", t), RunInfo(76, "canceled", t)]


def test_history_endpoint_only_completed_runs(admin, settings, monkeypatch):
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"
    monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: _MixedRuns())
    runs = admin.get("/nessus/scans/5/history").json()["runs"]
    assert [r["history_id"] for r in runs] == [77]


def test_create_rejects_unfinished_history_run(admin, app, settings, monkeypatch):
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"
    monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: _MixedRuns())
    cid = _make_client(app)
    for bad in ("78", "999"):
        r = admin.post("/requests", data={
            **_form(cid, source="scan", nessus_scan_id="5", nessus_history_id=bad),
            "csrf_token": csrf(admin, "/requests/new")})
        assert r.status_code == 400
        assert "Choose a finished run of this scan, or Latest." in r.text
    with _db(app) as s:
        assert s.scalar(select(Request)) is None


def test_create_history_check_nessus_error(admin, app, settings, monkeypatch):
    from nessus_report.integrations.nessus import NessusError
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"

    class Boom(_PickerClient):
        def scan_history(self, scan_id):
            raise NessusError("down")

    monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: Boom())
    cid = _make_client(app)
    r = admin.post("/requests", data={
        **_form(cid, source="scan", nessus_scan_id="5", nessus_history_id="77"),
        "csrf_token": csrf(admin, "/requests/new")})
    assert r.status_code == 400 and "Nessus scans could not be listed: down" in r.text


# --- run_import_pass ---

def test_run_import_pass_without_connection_skips_client(admin, app, settings, monkeypatch):
    called = []
    monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: called.append(1))
    requests_module.run_import_pass(app.state.session_factory, settings)
    assert called == []


@pytest.mark.parametrize("where", ["factory", "watch"])
def test_run_import_pass_swallows_errors(admin, app, settings, monkeypatch, where):
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"
    if where == "factory":
        def boom(conn): raise RuntimeError("x")
        monkeypatch.setattr(requests_module, "CLIENT_FACTORY", boom)
    else:
        monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: _PickerClient())
        def boom(*a, **k): raise RuntimeError("x")
        monkeypatch.setattr(requests_module, "watch_once", boom)
    requests_module.run_import_pass(app.state.session_factory, settings)


def test_run_import_pass_imports_waiting_request(admin, app, settings, write_nessus, monkeypatch):
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"
    content = write_nessus(_hosts(1, 2)).read_bytes()

    class Exporting(_PickerClient):
        def export_nessus(self, scan_id, dest, poll=5.0, timeout=1800, history_id=None):
            dest.write_bytes(content)

    monkeypatch.setattr(requests_module, "CLIENT_FACTORY", lambda conn: Exporting())
    cid = _make_client(app)
    with _db(app) as s:
        r = Request(client_id=cid, kind="new", ticket_no="T", requester="a", assessor="b",
                    report_date=__import__("datetime").date(2026, 1, 1), status="waiting_scan",
                    nessus_scan_id=5)
        s.add(r)
        s.commit()
        rid = r.id
    requests_module.run_import_pass(app.state.session_factory, settings)
    with _db(app) as s:
        assert s.get(Request, rid).status == "imported"
        assert len(_hosts_of(app, rid)) == 2


# --- host filters and select by IP list ----------------------------------------------

def _selected_ips(app, rid):
    return {h.ip for h in _hosts_of(app, rid) if h.selected}


def _select_ips(admin, rid, text):
    return admin.post(f"/requests/{rid}/hosts/select-ips",
                      data={"csrf_token": csrf(admin, f"/requests/{rid}"), "ips": text})


def test_select_ips_replaces_selection(admin, app, imported):
    rid, _ = imported
    r = _select_ips(admin, rid, "10.0.0.2")
    assert r.status_code == 303
    assert _selected_ips(app, rid) == {"10.0.0.2"}
    page = admin.get(f"/requests/{rid}").text
    assert "Selected 1 hosts." in page
    assert "1 of 2 hosts selected" in page
    assert "These lines matched no host" not in page


def test_select_ips_reports_unmatched(admin, app, imported):
    rid, _ = imported
    _select_ips(admin, rid, "10.0.0.1\n10.9.9.9\nnot-an-ip")
    assert _selected_ips(app, rid) == {"10.0.0.1"}
    page = admin.get(f"/requests/{rid}").text
    assert "Selected 1 hosts." in page
    assert "These lines matched no host or could not be read: 10.9.9.9, not-an-ip" in page


def test_detail_filters_and_selected_count(admin, app, imported):
    rid, _ = imported
    page = admin.get(f"/requests/{rid}?q=10.0.0.2").text
    assert 'aria-label="Select 10.0.0.2"' in page
    assert 'aria-label="Select 10.0.0.1"' not in page
    assert "2 of 2 hosts selected" in page
    assert 'value="10.0.0.2"' in page  # filter form keeps the query


def test_detail_min_sev_filter_and_dash_for_unknown(admin, app, imported):
    rid, _ = imported
    page = admin.get(f"/requests/{rid}?min_sev=3").text
    assert 'aria-label="Select 10.0.0.1"' in page and 'aria-label="Select 10.0.0.2"' in page
    with _db(app) as s:
        h = s.scalars(select(Host).where(Host.request_id == rid, Host.ip == "10.0.0.1")).one()
        h.sev_counts = None
        s.commit()
    page = admin.get(f"/requests/{rid}?min_sev=3").text
    assert 'aria-label="Select 10.0.0.1"' not in page
    assert 'aria-label="Select 10.0.0.2"' in page
    assert "–" in admin.get(f"/requests/{rid}").text
    assert admin.get(f"/requests/{rid}?min_sev=abc&valid=zzz").status_code == 200


def test_new_request_classification_falls_back_to_client_default(admin, app, write_nessus):
    cid = _make_client(app)
    cid2 = _make_client(app, "Plain")
    with _db(app) as s:
        s.get(Client, cid).default_classification = "Restricted"
        s.commit()
    page = admin.get("/requests/new").text
    assert re.search(r'name="classification" value=""[^>]*placeholder="Client default"', page)
    # the form sends the empty field as-is
    r = _create(admin, cid, write_nessus(_hosts(1)).read_bytes(), classification="")
    assert r.status_code == 303, r.text
    r2 = _create(admin, cid2, write_nessus(_hosts(1)).read_bytes(), classification="")
    assert r2.status_code == 303, r2.text
    with _db(app) as s:
        assert s.scalar(select(Request).where(Request.client_id == cid)).classification == "Restricted"
        assert s.scalar(select(Request).where(Request.client_id == cid2)).classification == "Confidential"


def test_retest_form_keeps_classification_prefill(admin, app, imported):
    rid, cid = imported
    page = admin.get(f"/requests/new?parent_id={rid}").text
    assert 'name="classification" value="Confidential"' in page


def test_select_ips_with_nothing_usable_keeps_selection(admin, app, imported):
    rid, _ = imported
    before = _selected_ips(app, rid)
    assert before
    for text in ("", "   \n ", "10.0.0.1, 10.0.0.2"):
        assert _select_ips(admin, rid, text).status_code == 303
        assert _selected_ips(app, rid) == before
    page = admin.get(f"/requests/{rid}").text
    assert "Enter at least one IP, range or CIDR." in page


def test_run_choice_survives_form_error(admin, app, settings, monkeypatch):
    cid = _make_client(app)
    settings.nessus_url, settings.nessus_access_key, settings.nessus_secret_key = "https://n", "a", "b"

    class FakeNessus:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *e): pass
        def list_folders(self):
            return []
        def list_scans(self):
            from datetime import datetime, timezone
            return [ScanInfo(5, "Weekly", "completed", 1, datetime.now(timezone.utc))]

    monkeypatch.setattr("nessus_report.services.nessus_conn.NessusClient", FakeNessus)
    r = admin.post("/requests", data={**_form(cid, source="scan", nessus_scan_id="5",
                                              nessus_history_id="77", ticket_no=""),
                                      "csrf_token": csrf(admin, "/requests/new")})
    assert r.status_code == 400
    assert 'id="scan-run" data-selected="77"' in r.text


def test_detail_shows_empty_filter_row(admin, app, imported):
    rid, _ = imported
    page = admin.get(f"/requests/{rid}?min_sev=4").text
    assert "No hosts match these filters." in page
    assert "No hosts match these filters." not in admin.get(f"/requests/{rid}").text


def test_request_cover_color_override_and_validation(admin, app, write_nessus):
    cid = _make_client(app)
    content = write_nessus(_hosts(1)).read_bytes()
    rid = _rid(_create(admin, cid, content, cover_color="#1a2b3c"))
    with _db(app) as s:
        assert s.get(Request, rid).cover_color == "#1A2B3C"

    def _update(**over):
        data = {"ticket_no": "T-1", "requester": "Ann", "assessor": "Bob",
                "report_date": "2026-11-10", "classification": "Confidential", "cover": "",
                "report_language": "", "cover_color": "", "csrf_token": csrf(admin, f"/requests/{rid}/edit")}
        data.update(over)
        return admin.post(f"/requests/{rid}", data=data)

    assert _update(cover_color="#445566").status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid).cover_color == "#445566"
    assert _update(cover_color="notacolor").status_code == 400
    assert _update(cover_color="#112233\n").status_code == 400
    with _db(app) as s:
        assert s.get(Request, rid).cover_color == "#445566"
    assert _update(cover_color="").status_code == 303
    with _db(app) as s:
        assert s.get(Request, rid).cover_color is None
    bad = _create(admin, cid, content, cover_color="notacolor")
    assert bad.status_code == 400
