import types
import zipfile
from datetime import date

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from webhelpers import csrf, login

from fake_ghcr import FakeGhcr
from nessus_report.config import Settings
from nessus_report.db.models import AuditEvent, Client, Host, Report, Request
from nessus_report.services import updates
from nessus_report.version import BuildInfo
from nessus_report.web.app import create_app
from nessus_report.web.routes import settings as settings_routes

PAGE = "/settings/updates"
SHA_OLD = "a" * 40
SHA_NEW = "b" * 40
UPD_TOKEN = "UPD-TOKEN-XYZZY-9917"
GH_TOKEN = "GH-TOKEN-QWERTY-4421"


def _restarting(request):
    # A real update stops this container, so the updater's answer never arrives.
    raise httpx.RemoteProtocolError("server disconnected")


class Net:
    """Programmable fake for GHCR and the updater; records every request."""

    def __init__(self):
        self.ghcr = FakeGhcr(SHA_NEW)
        self.updater = []
        self.updater_reply = _restarting

    @property
    def checks(self) -> int:
        """How many registry lookups were made (one pull token per lookup)."""
        return sum(1 for r in self.ghcr.calls if r.url.path == "/token")

    def __call__(self, request):
        if self.ghcr.handles(request):
            return self.ghcr(request)
        self.updater.append(request)
        return self.updater_reply(request)


@pytest.fixture(autouse=True)
def _build(monkeypatch):
    updates.clear_cache()
    monkeypatch.setattr(updates, "get_build_info",
                        lambda: BuildInfo("1.2.0", SHA_OLD, "2026-01-01"))
    yield
    updates.clear_cache()


@pytest.fixture
def net():
    return Net()


@pytest.fixture
def settings(tmp_path):
    from webhelpers import KEY
    return Settings(secret_key=KEY, data_dir=tmp_path / "data",
                    updater_token=UPD_TOKEN, github_token=GH_TOKEN)


@pytest.fixture
def app(settings, net):
    a = create_app(settings, start_background=False)
    a.state.update_transport = httpx.MockTransport(net)
    return a


def _post(c, path, _from=PAGE, **data):
    return c.post(path, data={"csrf_token": csrf(c, _from), **data})


def _add_job(app, status="running", ticket="T-1"):
    with app.state.session_factory() as s:
        cli = Client(name=f"Acme {ticket}")
        s.add(cli)
        s.flush()
        req = Request(client_id=cli.id, kind="new", ticket_no=ticket, requester="r",
                      assessor="a", report_date=date(2026, 6, 1), status="generating")
        s.add(req)
        s.flush()
        h = Host(request_id=req.id, name="h", ip="10.0.0.1", data_gz=b"")
        s.add(h)
        s.flush()
        s.add(Report(host_id=h.id, kind="new", status=status))
        s.commit()


def test_requires_admin_and_csrf(app, admin):
    admin.post("/settings/users", data={"username": "bob", "password": "bobs password 1",
                                        "role": "operator", "csrf_token": csrf(admin, "/settings")})
    # No CSRF token: rejected while still admin.
    assert admin.post(PAGE + "/apply").status_code == 403
    assert admin.post(PAGE + "/check").status_code == 403
    token = csrf(admin, PAGE)
    admin.post("/logout", data={"csrf_token": token})
    assert login(admin, "bob", "bobs password 1").status_code == 303
    assert admin.get(PAGE).status_code == 403
    token = csrf(admin, "/clients")
    assert admin.post(PAGE + "/apply", data={"csrf_token": token}).status_code == 403
    assert admin.post(PAGE + "/check", data={"csrf_token": token}).status_code == 403


def test_unauthenticated_is_refused(client):
    assert client.get(PAGE).status_code in (303, 401, 403)


def test_settings_links_to_page(admin):
    assert f'href="{PAGE}"' in admin.get("/settings").text


def test_page_shows_update_available(admin, net):
    r = admin.get(PAGE)
    assert r.status_code == 200
    assert SHA_OLD in r.text and SHA_NEW in r.text and "Update available" in r.text
    assert "disabled" not in r.text.split('action="/settings/updates/apply"')[1].split("</form>")[0]


def test_up_to_date(admin, net):
    net.ghcr.revision = SHA_OLD
    assert "Up to date" in admin.get(PAGE).text


def test_offline_shows_cannot_check_and_rest_of_app_works(admin, app):
    def boom(request):
        raise httpx.ConnectError("offline")
    app.state.update_transport = httpx.MockTransport(boom)
    r = admin.get(PAGE)
    assert r.status_code == 200 and "Cannot check right now" in r.text
    assert admin.get("/settings").status_code == 200
    assert admin.get("/healthz").status_code == 200
    assert admin.get("/clients").status_code == 200


def test_second_load_uses_cache_and_check_clears_it(admin, net):
    admin.get(PAGE)
    admin.get(PAGE)
    assert net.checks == 1
    r = _post(admin, PAGE + "/check")
    assert r.status_code == 303 and r.headers["location"] == PAGE
    admin.get(PAGE)
    assert net.checks == 2


def test_pinned_tag_makes_no_request_and_blocks_apply(app, net):
    app.state.settings.image_tag = "sha-abc1234"
    with TestClient(app, follow_redirects=False) as c:
        from webhelpers import do_setup
        do_setup(c)
        r = c.get(PAGE)
        assert "Pinned to IMAGE_TAG=sha-abc1234" in r.text and "disabled" in r.text
        r = _post(c, PAGE + "/apply")
        assert r.status_code == 409
    assert net.checks == 0 and net.updater == []


def test_dev_build_blocks_apply(admin, net, monkeypatch):
    monkeypatch.setattr(updates, "get_build_info", lambda: BuildInfo("0.0.0", "dev", ""))
    assert "Development build" in admin.get(PAGE).text
    assert _post(admin, PAGE + "/apply").status_code == 409
    assert net.updater == []


def test_empty_token_disables_button_and_never_calls_updater(app, net):
    app.state.settings.updater_token = ""
    with TestClient(app, follow_redirects=False) as c:
        from webhelpers import do_setup
        do_setup(c)
        page = c.get(PAGE).text
        assert "UPDATER_TOKEN is not set" in page and "disabled" in page
        assert _post(c, PAGE + "/apply").status_code == 409
    assert net.updater == []


def test_update_check_false_makes_no_request_but_apply_works(app, net):
    app.state.settings.update_check = False
    with TestClient(app, follow_redirects=False) as c:
        from webhelpers import do_setup
        do_setup(c)
        assert "Update checks are turned off" in c.get(PAGE).text
        assert net.checks == 0
        assert _post(c, PAGE + "/apply").status_code == 202
    assert len(net.updater) == 1


def test_active_jobs_block_with_409_and_list_tickets(admin, app, net):
    _add_job(app, "running", "T-ACTIVE-1")
    _add_job(app, "pending", "T-ACTIVE-2")
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 409
    assert "T-ACTIVE-1" in r.text and "T-ACTIVE-2" in r.text
    assert net.updater == []
    assert not list((app.state.settings.data_dir / "backups").glob("*")) if (
        app.state.settings.data_dir / "backups").exists() else True


def test_finished_jobs_do_not_block(admin, app, net):
    _add_job(app, "done", "T-DONE")
    assert _post(admin, PAGE + "/apply").status_code == 202


def test_force_overrides_active_jobs(admin, app, net):
    _add_job(app, "running")
    assert _post(admin, PAGE + "/apply", force="1").status_code == 202
    assert len(net.updater) == 1


def test_apply_success_backup_audit_and_202(admin, app, net):
    admin.get(PAGE)  # warms the cache so the audit row can name the target commit
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 202
    assert f'data-current-commit="{SHA_OLD}"' in r.text
    assert "/static/updates.js" in r.text
    assert f"IMAGE_TAG=sha-{SHA_OLD[:7]}" in r.text
    backups = list((app.state.settings.data_dir / "backups").glob("pre-update-*.zip"))
    assert len(backups) == 1
    with zipfile.ZipFile(backups[0]) as zf:
        assert "app.db" in zf.namelist()
    assert net.updater[0].headers["authorization"] == f"Bearer {UPD_TOKEN}"
    with app.state.session_factory() as s:
        ev = s.scalars(select(AuditEvent).where(AuditEvent.action == "update.apply")).one()
        assert ev.actor_username == "admin"
        assert SHA_OLD[:7] in ev.detail and SHA_NEW[:7] in ev.detail
    assert UPD_TOKEN not in r.text and GH_TOKEN not in r.text


def test_apply_with_read_timeout_from_updater_is_202(admin, app, net):
    def cut(request):
        raise httpx.ReadTimeout("restarting")
    net.updater_reply = cut
    assert _post(admin, PAGE + "/apply").status_code == 202


def test_apply_with_unreachable_updater_is_502_and_backup_kept(admin, app, net):
    def down(request):
        raise httpx.ConnectError("no route")
    net.updater_reply = down
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 502 and "unreachable" in r.text
    assert len(list((app.state.settings.data_dir / "backups").glob("pre-update-*.zip"))) == 1
    assert "backup was kept" in r.text


def test_apply_with_rejected_token_is_502(admin, net):
    net.updater_reply = lambda request: httpx.Response(401)
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 502 and "rejected the token" in r.text
    assert UPD_TOKEN not in r.text


def test_pre_update_backups_are_pruned_to_five(admin, app):
    backups = app.state.settings.data_dir / "backups"
    backups.mkdir(parents=True, exist_ok=True)
    for i in range(7):
        (backups / f"pre-update-2020010{i}-000000.zip").write_bytes(b"x")
    (backups / "keep-me.zip").write_bytes(b"x")
    assert _post(admin, PAGE + "/apply").status_code == 202
    names = sorted(p.name for p in backups.glob("pre-update-*.zip"))
    assert len(names) == 5
    assert "pre-update-20200100-000000.zip" not in names  # oldest gone
    assert names[-1] > "pre-update-2021"  # the new one is kept
    assert (backups / "keep-me.zip").exists()


def test_token_never_logged_or_rendered(admin, net, caplog):
    caplog.set_level("DEBUG")
    page = admin.get(PAGE).text
    r = _post(admin, PAGE + "/apply")
    for secret in (UPD_TOKEN, GH_TOKEN):
        assert secret not in caplog.text
        assert secret not in page and secret not in r.text


def test_page_renders_in_indonesian(admin):
    admin.cookies.set("ui_lang", "id")
    assert "Pembaruan" in admin.get(PAGE).text


def test_updates_js_is_served_without_inline_script(admin, net):
    js = admin.get("/static/updates.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    assert "/healthz" in js.text and "no-store" in js.text
    page = _post(admin, PAGE + "/apply").text
    assert "<script>" not in page


def test_blocked_pages_without_cache_never_claim_up_to_date(admin, app, net):
    _add_job(app, "running")
    r = _post(admin, PAGE + "/apply", _from="/settings")
    assert r.status_code == 409
    assert "Up to date" not in r.text
    assert "Not checked" in r.text
    assert net.checks == 0

    def down(request):
        raise httpx.ConnectError("no route")
    net.updater_reply = down
    r = _post(admin, PAGE + "/apply", _from="/settings", force="1")
    assert r.status_code == 502 and "Up to date" not in r.text
    assert net.checks == 0


def test_blocked_page_uses_cached_check(admin, app, net):
    admin.get(PAGE)
    _add_job(app, "running")
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 409 and "Update available" in r.text and SHA_NEW in r.text
    assert net.checks == 1


def test_fast_2xx_from_updater_means_no_newer_image(admin, app, net):
    net.updater_reply = lambda request: httpx.Response(200, json={})
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 200
    assert "No newer image was available" in r.text and "try again in a few minutes" in r.text
    assert "data-current-commit" not in r.text and "/static/updates.js" not in r.text
    assert len(net.updater) == 1
    with app.state.session_factory() as s:
        ev = s.scalars(select(AuditEvent).where(AuditEvent.action == "update.no_change")).one()
        assert "outcome=no_change" in ev.detail
    assert UPD_TOKEN not in r.text


def test_no_newer_image_message_in_indonesian(admin, net):
    net.updater_reply = lambda request: httpx.Response(200, json={})
    admin.cookies.set("ui_lang", "id")
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 200 and "Tidak ada image yang lebih baru" in r.text


def test_cut_connection_is_started_and_polls(admin, net):
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 202 and 'data-current-commit="' in r.text


def test_updater_error_is_audited_without_token(admin, app, net):
    net.updater_reply = lambda request: httpx.Response(401)
    assert _post(admin, PAGE + "/apply").status_code == 502
    with app.state.session_factory() as s:
        ev = s.scalars(select(AuditEvent).where(AuditEvent.action == "update.failed")).one()
        assert "rejected the token" in ev.detail
        assert UPD_TOKEN not in ev.detail and GH_TOKEN not in ev.detail


def test_force_checkbox_is_unchecked_on_active_jobs_page(admin, app, net):
    _add_job(app, "running")
    r = _post(admin, PAGE + "/apply")
    assert r.status_code == 409
    box = r.text.split('name="force"')[1].split(">")[0]
    assert "checked" not in box


def test_rollback_hint_on_stable_suggests_version_tag(app, net):
    app.state.settings.image_tag = "stable"
    with TestClient(app, follow_redirects=False) as c:
        from webhelpers import do_setup
        do_setup(c)
        r = _post(c, PAGE + "/apply")
    assert r.status_code == 202
    assert "IMAGE_TAG=1.2.0" in r.text and "IMAGE_TAG=sha-" not in r.text


def test_updater_client_ignores_proxy_env_but_check_client_honours_it(app, monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://proxy.invalid:3128")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    del app.state.update_transport  # production: no injected transport
    req = types.SimpleNamespace(app=app)
    with settings_routes._updater_client(req) as c:
        assert c.trust_env is False
        assert not c._mounts  # no proxy transport, so the Bearer token never reaches a proxy
    with settings_routes._check_client(req) as c:
        assert c.trust_env is True
        assert any(m is not None for m in c._mounts.values())


def test_apply_posts_through_a_client_without_env_trust(admin, net, monkeypatch):
    seen = []
    real = httpx.Client

    class Spy(real):
        def post(self, *a, **kw):
            seen.append(self.trust_env)
            return super().post(*a, **kw)
    monkeypatch.setattr(settings_routes.httpx, "Client", Spy)
    assert _post(admin, PAGE + "/apply").status_code == 202
    assert seen == [False] and len(net.updater) == 1
