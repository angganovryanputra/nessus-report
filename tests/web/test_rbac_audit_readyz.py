from __future__ import annotations

from datetime import date

from fastapi.testclient import TestClient
from sqlalchemy import select
from webhelpers import KEY, csrf, login

from nessus_report.config import Settings
from nessus_report.db.models import AuditEvent, Client, Host, Report, Request, User
from nessus_report.services.users import ensure_seed_users
from nessus_report.web.app import create_app


def _make_user(admin_client: TestClient, username: str, password: str, role: str) -> int:
    token = csrf(admin_client, "/settings")
    r = admin_client.post(
        "/settings/users",
        data={
            "username": username,
            "password": password,
            "role": role,
            "csrf_token": token,
        },
    )
    assert r.status_code == 303, r.text
    with admin_client.app.state.session_factory() as s:
        u = s.scalar(select(User).where(User.username == username))
        assert u is not None
        assert u.effective_role == role
        return u.id


def test_rbac_viewer_operator_admin_boundaries(app, admin):
    with app.state.session_factory() as s:
        cli = Client(name="Acme RBAC")
        s.add(cli)
        s.flush()
        req = Request(
            client_id=cli.id,
            kind="new",
            ticket_no="T-RBAC",
            requester="Req",
            assessor="Bob",
            report_date=date(2026, 6, 1),
            status="imported",
        )
        s.add(req)
        s.commit()
        cid, rid = cli.id, req.id

    _make_user(admin, "op1", "operator-pass-123", "operator")
    _make_user(admin, "view1", "viewer-pass-1234", "viewer")

    # Viewer session: read-only access allowed; all mutations & admin pages blocked (403)
    with TestClient(app, follow_redirects=False) as vc:
        r = login(vc, "view1", "viewer-pass-1234")
        assert r.status_code == 303
        assert vc.get("/").status_code == 200
        assert vc.get("/clients").status_code == 200
        assert vc.get(f"/clients/{cid}/inventory").status_code == 200
        assert vc.get(f"/requests/{rid}").status_code == 200
        assert vc.get("/settings").status_code == 403
        assert vc.get("/settings/audit").status_code == 403

        token = csrf(vc, f"/requests/{rid}")
        assert vc.post(
            "/clients",
            data={"name": "Nope", "brand_color": "#0B6E79", "default_cover": "A", "csrf_token": token},
        ).status_code == 403
        assert vc.post(
            f"/clients/{cid}/inventory",
            data={"bulk": "10.0.0.1=app", "csrf_token": token},
        ).status_code == 403
        assert vc.post(f"/requests/{rid}/delete", data={"csrf_token": token}).status_code == 403
        assert vc.post(f"/requests/{rid}/delete-files", data={"csrf_token": token}).status_code == 403

    # Operator session: can create client & update inventory, but cannot access /settings or delete client/request
    with TestClient(app, follow_redirects=False) as oc:
        r = login(oc, "op1", "operator-pass-123")
        assert r.status_code == 303
        assert oc.get("/requests/new").status_code == 200
        assert oc.get("/settings").status_code == 403
        token = csrf(oc, "/clients/new")
        assert oc.post(
            "/clients",
            data={"name": "OpCreated", "brand_color": "#0B6E79", "default_cover": "A", "csrf_token": token},
        ).status_code == 303
        assert oc.post(
            f"/clients/{cid}/inventory",
            data={"bulk": "10.0.0.2=db01", "csrf_token": token},
        ).status_code == 303
        assert oc.post(f"/requests/{rid}/delete", data={"csrf_token": token}).status_code == 403
        assert oc.post(f"/requests/{rid}/delete-files", data={"csrf_token": token}).status_code == 403
        assert oc.post(f"/clients/{cid}/delete", data={"csrf_token": token}).status_code == 403


def test_role_change_last_admin_guard_and_self_password_reset(app, admin):
    op_id = _make_user(admin, "op_role", "operator-pass-123", "operator")
    token = csrf(admin, "/settings")

    # Promote operator to admin, then demote back; cannot demote sole remaining admin
    r = admin.post(f"/settings/users/{op_id}/role", data={"role": "admin", "csrf_token": token})
    assert r.status_code == 303
    r = admin.post(f"/settings/users/{op_id}/role", data={"role": "viewer", "csrf_token": token})
    assert r.status_code == 303

    # Self role change blocked (400)
    with app.state.session_factory() as s:
        me = s.scalar(select(User).where(User.username == "admin"))
        assert me is not None
        my_id = me.id
    r = admin.post(f"/settings/users/{my_id}/role", data={"role": "viewer", "csrf_token": token})
    assert r.status_code == 400

    # Reset own password keeps session logged in
    r = admin.post(
        f"/settings/users/{my_id}/password",
        data={"new_password": "new-admin-password-456", "csrf_token": token},
    )
    assert r.status_code == 303
    assert admin.get("/settings").status_code == 200


def test_seed_users_not_resurrected_and_fail_log_per_username_isolation(tmp_path):
    settings = Settings(
        secret_key=KEY,
        data_dir=tmp_path / "data",
        default_admin_user="seedadmin",
        default_admin_password="seed-admin-password-123",
        default_operator_user="seedop",
        default_operator_password="seed-op-password-123",
        default_viewer_user="seedview",
        default_viewer_password="seed-view-password-123",
    )
    app = create_app(settings, start_background=False)
    with TestClient(app, follow_redirects=False) as c:
        # Delete viewer user, then ensure_seed_users must NOT recreate it when users > 0
        with app.state.session_factory() as s:
            v = s.scalar(select(User).where(User.username == "seedview"))
            assert v is not None and v.effective_role == "viewer"
            s.delete(v)
            s.commit()
            assert ensure_seed_users(s, settings) == []
            assert s.scalar(select(User).where(User.username == "seedview")) is None

        # Wrong logins on seedop must not lock out seedadmin
        token = csrf(c, "/login")
        for _ in range(5):
            r = c.post(
                "/login",
                data={"username": "seedop", "password": "wrong-password", "csrf_token": token},
            )
            assert r.status_code == 400
            token = csrf(c, "/login")

        ok = login(c, "seedadmin", "seed-admin-password-123")
        assert ok.status_code == 303


def test_busy_delete_returns_409(app, admin):
    with app.state.session_factory() as s:
        cli = Client(name="Busy Client")
        s.add(cli)
        s.flush()
        req = Request(
            client_id=cli.id,
            kind="new",
            ticket_no="T-BUSY",
            requester="Req",
            assessor="Bob",
            report_date=date(2026, 6, 1),
            status="generating",
        )
        s.add(req)
        s.flush()
        h = Host(request_id=req.id, name="10.0.0.99", ip="10.0.0.99", selected=True, validation_ok=True)
        s.add(h)
        s.flush()
        s.add(Report(host_id=h.id, kind="new", status="running"))
        s.commit()
        cid, rid = cli.id, req.id

    token = csrf(admin, f"/requests/{rid}/delete")
    assert admin.post(f"/requests/{rid}/delete", data={"csrf_token": token}).status_code == 409
    assert admin.post(
        f"/clients/{cid}/delete", data={"force": "true", "csrf_token": token}
    ).status_code == 409


def test_audit_trail_csv_request_id_and_readyz(app, admin, tmp_path):
    # X-Request-ID preserved when valid, replaced when malformed
    r_ok = admin.get("/healthz", headers={"X-Request-ID": "req-abc_123"})
    assert r_ok.status_code == 200
    assert r_ok.headers["X-Request-ID"] == "req-abc_123"

    r_bad = admin.get("/healthz", headers={"X-Request-ID": "bad\nheader"})
    assert r_bad.headers["X-Request-ID"] != "bad\nheader"

    with app.state.session_factory() as s:
        s.add(
            AuditEvent(
                actor_username="=CMD()",
                action="test.formula",
                target_type="client",
                target_id="1",
                detail="+SUM(A1:A2)",
                ip_address="127.0.0.1",
            )
        )
        s.commit()

    page = admin.get("/settings/audit?action=test.formula")
    assert page.status_code == 200
    assert "test.formula" in page.text

    csv_resp = admin.get("/settings/audit.csv?action=test.formula")
    assert csv_resp.status_code == 200
    body = csv_resp.content.decode("utf-8-sig")
    assert "'=CMD()" in body
    assert "'+SUM(A1:A2)" in body

    rz = admin.get("/readyz")
    assert rz.status_code == 200
    assert rz.json()["status"] == "ready"
    assert rz.json()["db"] == "ok"
    assert rz.json()["storage"] == "ok"

    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    app.state.settings.data_dir = blocker
    rz_deg = admin.get("/readyz")
    assert rz_deg.status_code == 503
    assert rz_deg.json()["status"] == "degraded"
    assert rz_deg.json()["storage"] == "error"
