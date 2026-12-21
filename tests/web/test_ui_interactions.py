"""UI interaction markup: styled file pickers and disclosure panels."""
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
    assert "Generation failed" in body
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
              "Next: deliver the reports", "Generation failed", "Importing the scan",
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
