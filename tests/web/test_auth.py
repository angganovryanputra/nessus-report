import time
from datetime import date

from fastapi.testclient import TestClient
from sqlalchemy import select

from nessus_report.config import Settings
from nessus_report.db.models import Client, Request, Setting, User
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.web import app as web_app
from nessus_report.web.app import create_app
import pytest

from webhelpers import KEY, PNG, SVG, csrf, do_setup, login


def _db(app):
    return app.state.session_factory()


# --- basics -----------------------------------------------------------------

def test_healthz_is_public(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_unauthenticated_clients_redirects_to_login(client):
    r = client.get("/clients")
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_login_redirects_to_setup_when_no_users(client):
    r = client.get("/login")
    assert r.status_code == 303
    assert r.headers["location"] == "/setup"


def test_security_headers(client):
    r = client.get("/healthz")
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


# --- setup ------------------------------------------------------------------

def test_setup_creates_admin_then_disappears(client, app):
    do_setup(client)
    with _db(app) as s:
        users = list(s.scalars(select(User)))
    assert [u.username for u in users] == ["admin"]
    assert users[0].is_admin
    assert users[0].password_hash.startswith("$argon2")
    assert "correct horse" not in users[0].password_hash
    # logged in straight after setup
    assert client.get("/clients").status_code == 200
    assert client.get("/setup").status_code == 404
    assert client.post("/setup", data={"username": "x", "password": "y" * 12,
                                       "confirm": "y" * 12}).status_code in (403, 404)
    # even with a valid token, setup stays gone
    token = csrf(client, "/clients")
    r = client.post("/setup", data={"username": "evil", "password": "y" * 12,
                                    "confirm": "y" * 12, "csrf_token": token})
    assert r.status_code == 404
    with _db(app) as s:
        assert s.scalar(select(User).where(User.username == "evil")) is None


def test_setup_race_second_submission_loses(client, app, monkeypatch):
    """Another setup commits between our pre-check and our commit: ours must roll back."""
    from nessus_report.web.routes import auth as auth_routes

    real = auth_routes.create_user

    def racing_create_user(session, *a, **kw):
        with app.state.session_factory() as other:
            other.add(User(username="first", password_hash="$argon2id$x", is_admin=True))
            other.commit()
        return real(session, *a, **kw)

    monkeypatch.setattr(auth_routes, "create_user", racing_create_user)
    token = csrf(client, "/setup")
    r = client.post("/setup", data={"username": "second", "password": "p" * 12,
                                    "confirm": "p" * 12, "csrf_token": token})
    assert r.status_code == 404
    with _db(app) as s:
        assert [u.username for u in s.scalars(select(User))] == ["first"]
    assert client.get("/clients").status_code == 303  # not logged in


def test_short_secret_key_refused(tmp_path):
    with pytest.raises(ValueError, match="SECRET_KEY must be at least 32"):
        create_app(Settings(secret_key="short", data_dir=tmp_path / "d"))


def test_missing_secret_key_explains_itself(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    s = Settings(_env_file=None, data_dir=tmp_path / "d")  # no SECRET_KEY anywhere
    with pytest.raises(ValueError, match="SECRET_KEY must be at least 32"):
        create_app(s)


def test_unwritable_data_dir_explains_fix(tmp_path, monkeypatch):
    from pathlib import Path

    def deny(self, *a, **kw):
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "write_bytes", deny)
    with pytest.raises(RuntimeError, match="chown -R 1001:1001 data"):
        web_app.check_data_dir(tmp_path / "d")


def test_data_dir_check_creates_tmp(tmp_path):
    web_app.check_data_dir(tmp_path / "d")
    assert (tmp_path / "d" / "tmp").is_dir()
    assert not (tmp_path / "d" / ".write-test").exists()


def test_setup_rejects_mismatched_or_short_password(client, app):
    token = csrf(client, "/setup")
    r = client.post("/setup", data={"username": "admin", "password": "short",
                                    "confirm": "short", "csrf_token": token})
    assert r.status_code == 400
    r = client.post("/setup", data={"username": "admin", "password": "long enough pw",
                                    "confirm": "different pw!", "csrf_token": token})
    assert r.status_code == 400
    with _db(app) as s:
        assert s.scalar(select(User)) is None


# --- CSRF -------------------------------------------------------------------

def test_post_without_csrf_is_forbidden(client):
    csrf(client, "/setup")  # session exists, but no token sent
    r = client.post("/setup", data={"username": "a", "password": "p" * 12, "confirm": "p" * 12})
    assert r.status_code == 403


def test_post_with_wrong_csrf_is_forbidden(admin):
    r = admin.post("/clients", data={"name": "Acme", "brand_color": "#112233",
                                     "default_cover": "A", "csrf_token": "nope"})
    assert r.status_code == 403
    r = admin.post("/logout", data={})
    assert r.status_code == 403


def test_post_without_session_is_forbidden(client):
    r = client.post("/login", data={"username": "a", "password": "b", "csrf_token": "x"})
    assert r.status_code == 403


# --- login / logout ---------------------------------------------------------

def test_login_failures_are_generic(admin):
    token = csrf(admin, "/clients")
    admin.post("/logout", data={"csrf_token": token})
    bad_pw = login(admin, "admin", "wrong password")
    no_user = login(admin, "nobody", "wrong password")
    assert bad_pw.status_code == no_user.status_code == 400
    msg = "Incorrect username or password."
    assert msg in bad_pw.text and msg in no_user.text
    assert admin.get("/clients").status_code == 303


def test_login_and_logout(admin):
    token = csrf(admin, "/clients")
    r = admin.post("/logout", data={"csrf_token": token})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert admin.get("/clients").status_code == 303
    r = login(admin, "admin", "correct horse battery")
    assert r.status_code == 303 and r.headers["location"] == "/clients"
    assert admin.get("/clients").status_code == 200


def test_session_cookie_flags(client):
    r = client.get("/setup")
    cookie = r.headers["set-cookie"].lower()
    assert "samesite=strict" in cookie
    assert "httponly" in cookie
    assert "secure" not in cookie


def test_session_cookie_secure_when_configured(tmp_path):
    s = Settings(secret_key=KEY, data_dir=tmp_path / "d", session_https_only=True)
    with TestClient(create_app(s, start_background=False), follow_redirects=False) as c:
        cookie = c.get("/setup").headers["set-cookie"].lower()
    assert "secure" in cookie


def test_deleted_user_session_is_rejected(admin, app):
    with _db(app) as s:
        s.query(User).delete()
        s.commit()
    assert admin.get("/clients").status_code == 303


def test_session_not_reused_by_recycled_user_id(admin, app):
    """SQLite may reuse a deleted row's id; an old cookie must not log in as the new user."""
    _add_user(admin, "bob", "bobs password 1")
    token = csrf(admin, "/clients")
    admin.post("/logout", data={"csrf_token": token})
    login(admin, "bob", "bobs password 1")
    with _db(app) as s:
        bob = s.scalar(select(User).where(User.username == "bob"))
        bob_id = bob.id
        s.delete(bob)
        s.commit()
        carol = User(id=bob_id, username="carol", password_hash="$argon2id$x", is_admin=True)
        s.add(carol)
        s.commit()
    assert admin.get("/clients").status_code == 303


# --- settings (admin only) --------------------------------------------------

def _add_user(c, username, password, is_admin=False):
    token = csrf(c, "/settings")
    data = {"username": username, "password": password, "csrf_token": token}
    if is_admin:
        data["is_admin"] = "on"
    return c.post("/settings/users", data=data)


def test_admin_adds_user_and_non_admin_gets_403(admin, app):
    assert _add_user(admin, "bob", "bobs password 1").status_code == 303
    token = csrf(admin, "/clients")
    admin.post("/logout", data={"csrf_token": token})
    assert login(admin, "bob", "bobs password 1").status_code == 303
    assert admin.get("/clients").status_code == 200
    assert admin.get("/settings").status_code == 403
    token = csrf(admin, "/clients")
    r = admin.post("/settings/users", data={"username": "eve", "password": "p" * 12,
                                            "csrf_token": token})
    assert r.status_code == 403
    with _db(app) as s:
        assert s.scalar(select(User).where(User.username == "eve")) is None


def test_duplicate_username_rejected(admin):
    assert _add_user(admin, "admin", "another password").status_code == 400


def test_admin_deletes_user_but_not_self(admin, app):
    _add_user(admin, "bob", "bobs password 1")
    with _db(app) as s:
        bob = s.scalar(select(User).where(User.username == "bob"))
        me = s.scalar(select(User).where(User.username == "admin"))
    token = csrf(admin, "/settings")
    assert admin.post(f"/settings/users/{me.id}/delete",
                      data={"csrf_token": token}).status_code == 400
    assert admin.post(f"/settings/users/{bob.id}/delete",
                      data={"csrf_token": token}).status_code == 303
    with _db(app) as s:
        assert [u.username for u in s.scalars(select(User))] == ["admin"]


def test_consultant_name_and_logo(admin, app, settings):
    token = csrf(admin, "/settings")
    r = admin.post("/settings", data={"consultant_name": "PT. Example", "csrf_token": token},
                   files={"consultant_logo": ("logo.png", PNG, "image/png")})
    assert r.status_code == 303
    with _db(app) as s:
        name = s.get(Setting, "consultant_name").value
        logo = s.get(Setting, "consultant_logo_path").value
    assert name == "PT. Example"
    assert logo.endswith(".png") and logo != "logo.png"
    assert (settings.data_dir / "assets" / logo).read_bytes() == PNG
    r = admin.post("/settings", data={"consultant_name": "PT. Example", "csrf_token": token},
                   files={"consultant_logo": ("logo.svg", SVG, "image/svg+xml")})
    assert r.status_code == 400
    with _db(app) as s:
        assert s.get(Setting, "consultant_logo_path").value == logo


# --- lifespan ---------------------------------------------------------------

def test_lifespan_recovers_interrupted_imports(tmp_path):
    s = Settings(secret_key=KEY, data_dir=tmp_path / "d")
    s.data_dir.mkdir(parents=True)
    engine = make_engine(s.data_dir / "app.db")
    init_db(engine)
    with SessionLocal(bind=engine) as db:
        c = Client(name="Acme")
        db.add(c)
        db.flush()
        common = dict(client_id=c.id, kind="new", ticket_no="T", requester="r", assessor="a",
                      report_date=date(2026, 1, 1))
        db.add_all([Request(status="importing", nessus_scan_id=7, **common),
                    Request(status="importing", **common),
                    Request(status="imported", **common)])
        db.commit()
    engine.dispose()
    app = create_app(s, start_background=False)
    with TestClient(app):
        with app.state.session_factory() as db:
            rows = list(db.scalars(select(Request).order_by(Request.id)))
    assert [r.status for r in rows] == ["waiting_scan", "failed", "imported"]
    assert rows[0].error is None
    assert rows[1].error == "Import was interrupted; please upload the file again."


def test_lifespan_removes_orphaned_part_files(tmp_path):
    s = Settings(secret_key=KEY, data_dir=tmp_path / "d")
    uploads = s.data_dir / "uploads"
    uploads.mkdir(parents=True)
    (uploads / "3.nessus.part").write_bytes(b"partial")
    (uploads / "upload-abc.nessus.part").write_bytes(b"partial")
    (uploads / "4.nessus").write_bytes(b"complete")
    app = create_app(s, start_background=False)
    with TestClient(app):
        assert sorted(p.name for p in uploads.iterdir()) == ["4.nessus"]


def test_stale_tick_requeues_stuck_reports(tmp_path):
    from datetime import timedelta

    from nessus_report.db.models import Host, Report
    from nessus_report.worker import queue

    s = Settings(secret_key=KEY, data_dir=tmp_path / "d")
    app = create_app(s, start_background=False)
    with TestClient(app):
        with app.state.session_factory() as db:
            c = Client(name="Acme")
            db.add(c)
            db.flush()
            r = Request(client_id=c.id, kind="new", ticket_no="T", requester="r",
                        assessor="a", report_date=date(2026, 1, 1), status="generating")
            db.add(r)
            db.flush()
            h = Host(request_id=r.id, name="h", ip="10.0.0.1")
            db.add(h)
            db.flush()
            old = queue.utcnow() - queue.STALE_RUNNING_AFTER - timedelta(minutes=1)
            db.add(Report(host_id=h.id, kind="new", status="running", attempts=1,
                          started_at=old))
            db.commit()
        web_app._stale_tick(app.state.session_factory)
        with app.state.session_factory() as db:
            assert db.scalar(select(Report.status)) == "pending"


def test_no_background_tasks_when_disabled(app):
    with TestClient(app):
        assert app.state.worker_pool is None
        assert app.state.background_tasks == []


def test_background_tasks_start_and_stop(tmp_path, monkeypatch):
    events: list[str] = []

    class FakePool:
        def __init__(self, settings, session_factory):
            self.session_factory = session_factory

        async def start(self):
            events.append("pool.start")

        async def stop(self):
            events.append("pool.stop")

    class FakeNessus:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

    monkeypatch.setattr(web_app, "WorkerPool", FakePool)
    monkeypatch.setattr("nessus_report.services.nessus_conn.NessusClient", FakeNessus)
    monkeypatch.setattr(web_app, "watch_once", lambda *a, **kw: events.append("watch") or [])
    monkeypatch.setattr(web_app, "janitor", lambda *a, **kw: events.append("janitor"))
    monkeypatch.setattr(web_app, "_stale_tick", lambda *a, **kw: events.append("stale"))
    s = Settings(secret_key=KEY, data_dir=tmp_path / "d", nessus_url="https://n:8834",
                 nessus_access_key="a", nessus_secret_key="b")
    app = create_app(s)
    with TestClient(app):
        deadline = time.monotonic() + 5
        while not {"watch", "janitor", "stale"} <= set(events) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(app.state.background_tasks) == 3
    assert events[0] == "pool.start"
    assert {"watch", "janitor", "stale"} <= set(events)
    assert events[-1] == "pool.stop"
    assert all(t.done() for t in app.state.background_tasks)


def test_watcher_scheduled_but_idle_without_connection(tmp_path, monkeypatch):
    class FakePool:
        def __init__(self, *a):
            pass

        async def start(self):
            pass

        async def stop(self):
            pass

    watched = []
    monkeypatch.setattr(web_app, "WorkerPool", FakePool)
    monkeypatch.setattr(web_app, "janitor", lambda *a, **kw: None)
    monkeypatch.setattr(web_app, "_stale_tick", lambda *a, **kw: None)
    monkeypatch.setattr(web_app, "watch_once", lambda *a, **kw: watched.append(1) or [])
    s = Settings(secret_key=KEY, data_dir=tmp_path / "d", nessus_url="https://n:8834")
    app = create_app(s)
    with TestClient(app):
        assert len(app.state.background_tasks) == 3  # janitor + stale sweep + watcher
        web_app._watch_tick(s, app.state.session_factory)
    assert watched == []


def test_consultant_logo_webp_is_converted_and_trimmed(admin, app, settings):
    import io

    from PIL import Image

    im = Image.new("RGBA", (600, 300), (0, 0, 0, 0))
    im.paste((20, 60, 140, 255), (200, 100, 400, 200))
    buf = io.BytesIO()
    im.save(buf, format="WEBP", lossless=True)
    token = csrf(admin, "/settings")
    r = admin.post("/settings", data={"consultant_name": "PT. Example", "csrf_token": token},
                   files={"consultant_logo": ("logo.webp", buf.getvalue(), "image/webp")})
    assert r.status_code == 303
    with _db(app) as s:
        logo = s.get(Setting, "consultant_logo_path").value
    assert logo.endswith(".png")
    with Image.open(settings.data_dir / "assets" / logo) as stored:
        assert stored.size[0] < 260 and stored.size[1] < 130  # empty margins cropped
