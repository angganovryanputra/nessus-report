"""UI interaction markup: styled file pickers and disclosure panels."""
from pathlib import Path

import pytest
from test_requests import _create, _db, _hosts, _make_client, _rid
from webhelpers import csrf


@pytest.fixture
def request_id(admin, app, write_nessus):
    cid = _make_client(app)
    return _rid(_create(admin, cid, write_nessus(_hosts(1, 2)).read_bytes()))


def test_dropzones_are_labels_with_cta(admin):
    body = admin.get("/requests/new").text
    assert '<label class="dropzone" data-file-drop>' in body
    assert "Choose a file" in body
    assert "style=" not in body


def test_request_detail_disclosures(admin, request_id):
    body = admin.get(f"/requests/{request_id}").text
    assert body.count('class="card disclosure"') == 2


def test_flash_renders_as_toast(admin):
    token = csrf(admin, "/account/password")
    r = admin.post("/account/password", data={
        "current_password": "correct horse battery", "new_password": "a brand new passphrase",
        "confirm_password": "a brand new passphrase", "csrf_token": token})
    assert r.status_code == 303
    body = admin.get("/account/password").text
    assert 'class="toast toast-ok"' in body
    assert "Password updated." in body
    assert 'class="toast-region"' in body
    assert "data-toast-close" in body
    assert "style=" not in body


def test_default_password_banner_stays_inline(tmp_path):
    from fastapi.testclient import TestClient
    from webhelpers import KEY, login

    from nessus_report.config import Settings
    from nessus_report.services.users import STATIC_DEFAULT_PASSWORDS
    from nessus_report.web.app import create_app

    pw = STATIC_DEFAULT_PASSWORDS["admin"]
    settings = Settings(secret_key=KEY, data_dir=tmp_path / "data",
                        default_admin_user="admin", default_admin_password=pw)
    with TestClient(create_app(settings, start_background=False), follow_redirects=False) as c:
        login(c, "admin", pw)
        body = c.get("/").text
    assert "still uses the default password" in body
    assert '<div class="error" role="alert">' in body


def test_dashboard_rows_are_clickable(admin, request_id):
    body = admin.get("/").text
    assert f'data-href="/requests/{request_id}"' in body
    assert "style=" not in body


def test_client_rows_are_clickable(admin, request_id):
    body = admin.get("/clients").text
    assert 'data-href="/clients/' in body
    assert "/edit\"" in body


def test_lane_card_single_action_is_stretched(admin, app, request_id):
    from nessus_report.db.models import Request

    with _db(app) as s:
        s.get(Request, request_id).status = "waiting_scan"
        s.commit()
    body = admin.get("/").text
    assert 'class="flow-link-stretch"' in body


def test_lane_card_with_button_is_not_stretched(admin, request_id):
    body = admin.get("/").text
    assert "flow-link-stretch" not in body.split("</ol>")[0].split("Review hosts", 1)[1]


def test_copy_buttons_on_request_page(admin, request_id):
    body = admin.get(f"/requests/{request_id}").text
    assert 'class="copy-btn"' in body
    assert 'data-copy="10.0.0.1"' in body
    import re
    assert re.search(r'data-copy="[^"]+"[^>]*aria-label="Copy ticket number"', body)
    assert "style=" not in body


def test_copy_strings_translated():
    from nessus_report.web.i18n import JS_KEYS, gettext
    assert "Copied" in JS_KEYS and "Copy failed" in JS_KEYS
    assert gettext("Copy {label}", "id") == "Salin {label}"
    assert gettext("Copied", "id") == "Disalin"


def test_copy_button_label_translated_in_indonesian(admin, request_id):
    admin.get("/ui-lang/id", follow_redirects=False)
    body = admin.get(f"/requests/{request_id}").text
    assert 'aria-label="Salin nomor ticket"' in body
    assert 'aria-label="Salin alamat IP"' in body
    assert 'title="Salin alamat IP"' in body


def test_shortcuts_dialog_present(admin, app):
    body = admin.get("/").text
    assert 'id="shortcuts-dialog"' in body
    assert "<kbd>/</kbd>" in body
    assert "data-shortcuts-open" in body
    assert "style=" not in body
    dlg = body.split('id="shortcuts-dialog"', 1)[1].split("</dialog>", 1)[0]
    assert "New request" in dlg

    from fastapi.testclient import TestClient
    from test_rbac_audit_readyz import _make_user
    from webhelpers import login
    _make_user(admin, "view4", "viewer-pass-1234", "viewer")
    with TestClient(app, follow_redirects=False) as vc:
        assert login(vc, "view4", "viewer-pass-1234").status_code == 303
        vbody = vc.get("/").text
    vdlg = vbody.split('id="shortcuts-dialog"', 1)[1].split("</dialog>", 1)[0]
    assert "Search this page" in vdlg
    assert "New request" not in vdlg


def test_shortcuts_strings_translated(admin):
    from nessus_report.web.i18n import gettext
    assert gettext("Keyboard shortcuts", "id") == "Pintasan keyboard"
    assert gettext("then", "id") == "lalu"
    admin.get("/ui-lang/id", follow_redirects=False)
    assert "Cari di halaman ini" in admin.get("/").text


def test_next_step_for_imported_request(admin, app, request_id):
    from nessus_report.db.models import Host
    with _db(app) as s:
        for h in s.query(Host).filter_by(request_id=request_id):
            h.server_name = ""
        s.commit()
    body = admin.get(f"/requests/{request_id}").text
    assert 'class="next-step next-step-info"' in body
    assert "Next: name the hosts" in body
    assert 'href="#hosts"' in body
    assert 'id="hosts"' in body
    assert "style=" not in body


def test_next_step_for_generated_request(admin, app, request_id):
    from nessus_report.db.models import Request as Req
    with _db(app) as s:
        s.get(Req, request_id).status = "generated"
        s.commit()
    body = admin.get(f"/requests/{request_id}").text
    assert "Next: deliver the reports" in body
    assert "next-step-ok" in body


def test_next_step_for_failed_request(admin, app, request_id):
    from nessus_report.db.models import Request as Req
    with _db(app) as s:
        s.get(Req, request_id).status = "failed"
        s.commit()
    body = admin.get(f"/requests/{request_id}").text
    assert "Import failed" in body
    assert "next-step-bad" in body


def test_next_step_absent_when_archived(admin, app, request_id):
    from nessus_report.db.models import Request as Req
    with _db(app) as s:
        s.get(Req, request_id).status = "archived"
        s.commit()
    assert 'class="next-step' not in admin.get(f"/requests/{request_id}").text


def test_first_run_checklist(admin):
    body = admin.get("/").text
    assert 'class="setup-checklist"' in body
    assert "Add a client" in body
    assert 'href="/clients/new"' in body
    assert "Create your first request" in body


def test_checklist_marks_client_done(admin, app):
    _make_client(app)
    body = admin.get("/").text
    assert "setup-done" in body


def test_workflow_strings_translated():
    from nessus_report.web.i18n import ID
    for k in ("Next: attach the scan", "Next: name the hosts", "Next: generate the reports",
              "Next: deliver the reports", "Import failed", "Some reports failed", "Importing the scan",
              "Generating reports", "Add a client", "Create your first request",
              "Review hosts", "Go to hosts", "Set up in three steps", "Done"):
        assert k in ID, k


def test_next_step_when_all_hosts_named(admin, app, request_id):
    from nessus_report.db.models import Host
    with _db(app) as s:
        for h in s.query(Host).filter_by(request_id=request_id):
            h.server_name = "SRV"
        s.commit()
    assert "Next: generate the reports" in admin.get(f"/requests/{request_id}").text


# --- Final fix wave -------------------------------------------------------------------

def _set_status(app, rid, status, error=None):
    from nessus_report.db.models import Request as Req
    with _db(app) as s:
        r = s.get(Req, rid)
        r.status = status
        r.error = error
        s.commit()


def _fail_one_report(app, rid):
    from nessus_report.db.models import Host, Report
    with _db(app) as s:
        h = s.query(Host).filter_by(request_id=rid).first()
        s.add(Report(host_id=h.id, kind="new", status="failed", error="boom"))
        s.commit()


def _next_step(body):
    return body.split('class="next-step', 1)[1].split('role="note">', 1)[1].split("\n</div>", 1)[0]


def _viewer(admin, app, name="view9"):
    from fastapi.testclient import TestClient
    from test_rbac_audit_readyz import _make_user
    from webhelpers import login
    _make_user(admin, name, "viewer-pass-1234", "viewer")
    vc = TestClient(app, follow_redirects=False)
    vc.__enter__()
    assert login(vc, name, "viewer-pass-1234").status_code == 303
    return vc


def test_icons_carry_the_shared_base_class(admin, app, request_id):
    _set_status(app, request_id, "failed", "Import failed: ValueError")
    body = admin.get(f"/requests/{request_id}").text
    assert 'class="icon copy-svg"' in body
    assert 'class="icon dropzone-icon"' in body
    assert 'class="icon next-step-icon"' in body
    assert 'class="icon nav-icon"' in body
    css = (Path(__file__).resolve().parents[2] / "src/nessus_report/web/static/app.css").read_text("utf-8")
    base = css.split("\n.icon {", 1)[1].split("}", 1)[0]
    assert "stroke: currentColor" in base and "fill: none" in base


def test_import_failed_card_points_to_upload(admin, app, request_id):
    _set_status(app, request_id, "failed", "Import failed: ValueError")
    body = admin.get(f"/requests/{request_id}").text
    card = _next_step(body)
    assert "Import failed" in card
    assert "Upload the .nessus export again below." in card
    assert 'href="#upload"' in card and "Upload Nessus Scan" in card
    assert "Retry" not in card
    assert 'id="upload"' in body
    assert "Generation failed" not in body
    rail = body.split('<ol class="rail"', 1)[1].split("</ol>", 1)[0]
    first = rail.split("<li", 2)[1]
    assert "is-failed" in first and "Scan imported" in first
    assert rail.count("is-failed") == 1


def test_import_failed_card_in_indonesian(admin, app, request_id):
    _set_status(app, request_id, "failed", "Import failed: ValueError")
    admin.get("/ui-lang/id", follow_redirects=False)
    card = _next_step(admin.get(f"/requests/{request_id}").text)
    assert "Impor gagal" in card
    assert "Unggah Scan Nessus" in card
    assert "Ulangi" not in card


def test_generated_with_failed_report_names_the_retry_button(admin, app, request_id):
    _set_status(app, request_id, "generated")
    _fail_one_report(app, request_id)
    body = admin.get(f"/requests/{request_id}").text
    card = _next_step(body)
    assert "Some reports failed" in card
    assert "Retry 1 failed" in card
    assert "next-step-bad" in body
    assert "Next: deliver the reports" not in body
    assert "Retry 1 failed</button>" in body.replace("\n", "")
    rail = body.split('<ol class="rail"', 1)[1].split("</ol>", 1)[0]
    third = rail.split("<li", 4)[3]
    assert "is-failed" in third


def test_generated_with_failed_report_in_indonesian(admin, app, request_id):
    _set_status(app, request_id, "generated")
    _fail_one_report(app, request_id)
    admin.get("/ui-lang/id", follow_redirects=False)
    body = admin.get(f"/requests/{request_id}").text
    card = _next_step(body)
    assert "Ulangi 1 yang gagal" in card
    assert "Retry" not in card


def test_dashboard_import_failure_note_sits_in_lane_one(admin, app, request_id):
    _set_status(app, request_id, "failed", "Import failed: ValueError")
    body = admin.get("/").text
    lane = body.split('<ol class="flow-lane"', 1)[1].split("</ol>", 1)[0]
    lanes = lane.split('<li class="flow-step')
    assert "is-bad" in lanes[1] and f'href="/requests/{request_id}"' in lanes[1]
    assert "is-bad" not in lanes[3]
    assert "Ready to deliver" in lanes[4]


def test_indonesian_next_step_copy_names_real_buttons():
    from nessus_report.web.i18n import ID, gettext
    assert "Buat laporan terpilih" in gettext("Check the hosts you want, then press Generate selected.", "id")
    assert not [k for k, v in ID.items() if "pindaian" in v]
    assert not [v for v in ID.values() if "Generate selected" in v or "Retry failed" in v]


def test_unnamed_hosts_copy_has_no_agreement_error(admin, app, request_id):
    from nessus_report.db.models import Host
    with _db(app) as s:
        hosts = s.query(Host).filter_by(request_id=request_id).all()
        hosts[0].server_name = ""
        hosts[1].server_name = "SRV"
        s.commit()
    body = admin.get(f"/requests/{request_id}").text
    assert "Hosts without a server name: 1." in body
    assert "still have" not in body


def test_draft_card_points_to_upload_and_does_not_promise_refresh(admin, app, request_id):
    _set_status(app, request_id, "draft")
    card = _next_step(admin.get(f"/requests/{request_id}").text)
    assert "Next: attach the scan" in card
    assert "Upload the .nessus export below." in card
    assert 'href="#upload"' in card
    assert "updates by itself" not in card


def test_viewer_next_step_has_no_action(admin, app, request_id):
    from nessus_report.db.models import Host
    with _db(app) as s:
        for h in s.query(Host).filter_by(request_id=request_id):
            h.server_name = ""
        s.commit()
    vc = _viewer(admin, app)
    try:
        card = _next_step(vc.get(f"/requests/{request_id}").text)
    finally:
        vc.__exit__(None, None, None)
    assert "Next: name the hosts" in card
    assert "Waiting for an editor to name the hosts." in card
    assert "<a " not in card


def test_viewer_checklist_asks_for_an_editor(admin, app):
    vc = _viewer(admin, app, "view10")
    try:
        body = vc.get("/").text
    finally:
        vc.__exit__(None, None, None)
    checklist = body.split('class="setup"', 1)[1].split("</ol>", 1)[0]
    assert "Ask an editor or administrator to complete these steps." in body
    assert 'class="button' not in checklist


def test_checklist_button_uses_plus_icon(admin):
    body = admin.get("/").text
    assert "+ New request" not in body


def test_rail_marks_current_step_for_assistive_tech(admin, app, request_id):
    body = admin.get(f"/requests/{request_id}").text
    rail = body.split('<ol class="rail"', 1)[1].split("</ol>", 1)[0]
    assert rail.count('aria-current="step"') == 1
    assert '<span class="sr-only">Completed</span>' in rail
    assert '<span class="sr-only">Current step</span>' in rail
    admin.get("/ui-lang/id", follow_redirects=False)
    rail_id = admin.get(f"/requests/{request_id}").text.split('<ol class="rail"', 1)[1]
    assert '<span class="sr-only">Selesai</span>' in rail_id


def test_toast_region_has_one_live_mechanism_and_main_is_focusable(admin):
    token = csrf(admin, "/account/password")
    admin.post("/account/password", data={
        "current_password": "correct horse battery", "new_password": "a brand new passphrase",
        "confirm_password": "a brand new passphrase", "csrf_token": token})
    body = admin.get("/account/password").text
    region = body.split('class="toast-region"', 1)[1].split(">", 1)[0]
    assert "aria-live" not in region
    assert '<main id="main" tabindex="-1"' in body


def test_mobile_bar_says_new_request(admin):
    body = admin.get("/").text
    bar = body.split('class="mobile-bar"', 1)[1].split("</div>", 1)[0]
    assert "New request" in bar


def test_dropzone_name_is_a_span(admin):
    body = admin.get("/requests/new").text
    assert '<span class="dropzone-name"' in body
    assert '<div class="dropzone-name"' not in body
