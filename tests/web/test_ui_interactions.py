"""UI interaction markup: styled file pickers and disclosure panels."""
import pytest
from test_requests import _create, _hosts, _make_client, _rid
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
