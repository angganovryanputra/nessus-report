import httpx

from nessus_report.config import Settings
from nessus_report.integrations.nessus import NessusAuthError
from nessus_report.services.nessus_conn import conn_status, open_client, resolve_conn
from nessus_report.web import app as app_module
from nessus_report.web.routes import settings as settings_routes
from webhelpers import KEY, csrf, login

PAGE = "/settings/nessus"
URL = "https://nessus.local:8834"


def _db(app):
    return app.state.session_factory()


def _save(c, **over):
    data = {"url": URL, "access_key": "AK00001234", "secret_key": "SKSECRET5678",
            "verify_tls": "true", "csrf_token": csrf(c, PAGE)}
    data.update(over)
    return c.post(PAGE, data=data)


def _conn(app):
    with _db(app) as s:
        return resolve_conn(s, app.state.settings)


def test_requires_admin(admin):
    admin.post("/settings/users", data={"username": "bob", "password": "bobs password 1",
                                        "csrf_token": csrf(admin, "/settings")})
    admin.post("/logout", data={"csrf_token": csrf(admin, "/clients")})
    assert login(admin, "bob", "bobs password 1").status_code == 303
    assert admin.get(PAGE).status_code == 403


def test_settings_links_to_page(admin):
    assert 'href="/settings/nessus"' in admin.get("/settings").text


def test_save_and_hint(admin, app):
    r = _save(admin)
    assert r.status_code == 303
    page = admin.get(PAGE)
    assert "Nessus connection saved." in page.text
    assert "1234" in page.text
    assert "AK00001234" not in page.text
    assert "SKSECRET5678" not in page.text
    assert _conn(app).secret_key == "SKSECRET5678"


def test_keys_are_stripped(admin, app):
    assert _save(admin, access_key=" AK00001234\n", secret_key="SKSECRET5678\r\n",
                 url=f"  {URL}  ").status_code == 303
    c = _conn(app)
    assert (c.access_key, c.secret_key, c.url) == ("AK00001234", "SKSECRET5678", URL)


def test_blank_keys_keep_existing(admin, app):
    _save(admin)
    r = _save(admin, url="https://other.local:8834", access_key="", secret_key="",
              verify_tls="")
    assert r.status_code == 303
    c = _conn(app)
    assert c.access_key == "AK00001234" and c.secret_key == "SKSECRET5678"
    assert c.url == "https://other.local:8834" and c.verify is False


def test_blank_keys_without_stored_rejected(admin):
    r = _save(admin, access_key="", secret_key="")
    assert r.status_code == 400
    assert "Enter both the access key and the secret key." in r.text


def test_rejects_bad_url(admin, app):
    r = _save(admin, url="nessus.local:8834")
    assert r.status_code == 400
    assert "Enter the Nessus address, for example https://nessus.local:8834." in r.text
    assert _conn(app) is None


def _mock_factory(handler):
    return lambda conn: open_client(conn, transport=httpx.MockTransport(handler))


def test_test_connection_ok(admin, monkeypatch):
    _save(admin)
    seen = {}

    def handler(request):
        seen["keys"] = request.headers["X-ApiKeys"]
        return httpx.Response(200, json={"scans": [
            {"id": 1, "name": "a", "status": "completed", "folder_id": 3,
             "last_modification_date": 1}, {"id": 2, "name": "b", "status": "completed",
                                            "folder_id": 3, "last_modification_date": 2}]})

    monkeypatch.setattr(settings_routes, "CLIENT_FACTORY", _mock_factory(handler))
    r = admin.post(PAGE + "/test", data={"csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 303
    assert "Connected. 2 scans visible." in admin.get(PAGE).text
    assert "AK00001234" in seen["keys"]


def test_test_connection_error(admin, monkeypatch):
    _save(admin)
    monkeypatch.setattr(settings_routes, "CLIENT_FACTORY",
                        _mock_factory(lambda req: httpx.Response(401, json={})))
    r = admin.post(PAGE + "/test", data={"csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 400
    assert "Nessus could not be reached:" in r.text
    assert "HTTP 401" in r.text
    assert "SKSECRET5678" not in r.text


def test_generate_saves_keys(admin, app, monkeypatch):
    calls = {}

    def fake(url, username, password, verify=False, transport=None):
        calls.update(url=url, username=username, password=password, verify=verify)
        return "GA0009", "GS"

    monkeypatch.setattr(settings_routes, "KEYGEN", fake)
    page = admin.get(PAGE).text
    assert "Generating replaces this Nessus user's current API keys." in page
    r = admin.post(PAGE + "/generate", data={
        "url": URL, "username": "svc", "password": "hunter2-pass", "verify_tls": "true",
        "csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 303
    c = _conn(app)
    assert (c.access_key, c.secret_key, c.url, c.verify) == ("GA0009", "GS", URL, True)
    assert calls["password"] == "hunter2-pass"
    after = admin.get(PAGE).text
    assert "API keys generated and saved." in after
    assert "hunter2-pass" not in after


def test_generate_rejected_shows_message(admin, app, monkeypatch):
    def fake(*a, **k):
        raise NessusAuthError("Nessus rejected the username or password.")

    monkeypatch.setattr(settings_routes, "KEYGEN", fake)
    r = admin.post(PAGE + "/generate", data={
        "url": URL, "username": "svc", "password": "hunter2-pass",
        "csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 400
    assert "Nessus rejected the username or password." in r.text
    assert "hunter2-pass" not in r.text
    assert _conn(app) is None


def test_generate_rejects_bad_url(admin):
    r = admin.post(PAGE + "/generate", data={
        "url": "nope", "username": "svc", "password": "x", "csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 400
    assert "Enter the Nessus address" in r.text


def test_env_read_only(tmp_path):
    from fastapi.testclient import TestClient
    from webhelpers import do_setup
    s = Settings(secret_key=KEY, data_dir=tmp_path / "data", nessus_url=URL,
                 nessus_access_key="ENVAK0042", nessus_secret_key="ENVSECRET")
    with TestClient(app_module.create_app(s, start_background=False),
                    follow_redirects=False) as c:
        do_setup(c)
        page = c.get(PAGE)
        assert "Set in .env." in page.text
        assert "ENVSECRET" not in page.text and "ENVAK0042" not in page.text
        r = c.post(PAGE, data={"url": URL, "access_key": "A", "secret_key": "B",
                               "csrf_token": csrf(c, PAGE)})
        assert r.status_code == 400
        assert "The connection is set in .env." in r.text


def test_page_reports_unreadable_keys(admin, app, settings):
    from fastapi.testclient import TestClient
    _save(admin)
    other = Settings(secret_key="another-secret-key-0123456789-abcdef", data_dir=settings.data_dir)
    app2 = app_module.create_app(other, start_background=False)
    with TestClient(app2, follow_redirects=False) as c2:
        assert login(c2, "admin", "correct horse battery").status_code == 303
        with app2.state.session_factory() as s:
            assert conn_status(s, other) == "unreadable"
        page = c2.get(PAGE)
        assert ("The saved keys can't be read because SECRET_KEY changed. "
                "Enter the keys again.") in page.text.replace("&#39;", "'")


def test_remove(admin, app):
    _save(admin)
    r = admin.post(PAGE + "/remove", data={"csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 303
    assert _conn(app) is None
    assert "Nessus keys removed." in admin.get(PAGE).text


def test_settings_shows_consultant_default_placeholder(admin):
    assert 'placeholder="PT. PGAS Telekomunikasi Nusantara (PGNCOM)"' in admin.get("/settings").text


def test_save_rejects_malformed_urls(admin, app):
    for bad in ("https://nessus:88a4", "http://[::1", "https://"):
        r = _save(admin, url=bad)
        assert r.status_code == 400, bad
        assert "Enter the Nessus address, for example https://nessus.local:8834." in r.text
    assert _conn(app) is None
    r = admin.post(PAGE + "/generate", data={"url": "https://nessus:88a4", "username": "u",
                                             "password": "p", "csrf_token": csrf(admin, PAGE)})
    assert r.status_code == 400


def test_malformed_stored_url_does_not_break_new_request(admin, app, settings):
    from nessus_report.services.nessus_conn import save_conn
    with _db(app) as s:
        save_conn(s, app.state.settings, "https://nessus:88a4", "AK", "SK", False)
        s.commit()
    r = admin.get("/requests/new")
    assert r.status_code == 200
    assert "could not be listed" in r.text
    assert admin.post(PAGE + "/test", data={"csrf_token": csrf(admin, PAGE)}).status_code == 400
    assert "AK" not in r.text.replace("Nessus", "")


def test_conn_repr_hides_keys(admin, app):
    _save(admin)
    text = repr(_conn(app))
    assert "AK00001234" not in text and "SKSECRET5678" not in text


def test_unreadable_page_prefills_url(admin, app, settings):
    from fastapi.testclient import TestClient
    _save(admin)
    other = Settings(secret_key="another-secret-key-0123456789-abcdef", data_dir=settings.data_dir)
    app2 = app_module.create_app(other, start_background=False)
    with TestClient(app2, follow_redirects=False) as c2:
        assert login(c2, "admin", "correct horse battery").status_code == 303
        assert f'value="{URL}"' in c2.get(PAGE).text


def test_env_mode_remove_refused(tmp_path):
    from fastapi.testclient import TestClient
    from webhelpers import do_setup
    s = Settings(secret_key=KEY, data_dir=tmp_path / "data", nessus_url=URL,
                 nessus_access_key="ENVAK0042", nessus_secret_key="ENVSECRET")
    with TestClient(app_module.create_app(s, start_background=False),
                    follow_redirects=False) as c:
        do_setup(c)
        r = c.post(PAGE + "/remove", data={"csrf_token": csrf(c, PAGE)})
        assert r.status_code == 400
        assert "The connection is set in .env." in r.text
