from datetime import date

from webhelpers import do_setup

from nessus_report.db.models import Client, Host, Request


def _seed(app):
    with app.state.session_factory() as s:
        a, b = Client(name="A"), Client(name="B")
        s.add_all([a, b])
        s.flush()
        for cl, st, ip, sev in ((a, "generated", "10.0.0.1", {"4": 2}),
                                (a, "imported", "10.0.0.2", {"4": 5}),
                                (b, "generated", "10.0.0.3", {"3": 4})):
            r = Request(client_id=cl.id, kind="new", ticket_no="T", requester="r", assessor="a",
                        report_date=date(2026, 1, 1), status=st)
            s.add(r)
            s.flush()
            s.add(Host(request_id=r.id, name=ip, ip=ip, sev_counts=sev, data_gz=b"corrupt"))
        s.commit()
        return a.id


def test_api_overview_requires_auth_and_filters_by_client_and_status(app, client):
    r = client.get("/api/overview")
    assert r.status_code in (303, 401)
    do_setup(client)
    aid = _seed(app)
    full = client.get("/api/overview")
    assert full.status_code == 200
    assert full.json()["kpis"]["total_hosts"] == 3
    r = client.get(f"/api/overview?client_id={aid}&status=generated")
    assert r.status_code == 200
    d = r.json()
    assert [n["ip"] for n in d["nodes"]] == ["10.0.0.1"]
    assert d["kpis"]["critical"] == 2 and d["kpis"]["total_requests"] == 1


def test_api_overview_rejects_unknown_status_and_bad_client_id(admin):
    assert admin.get("/api/overview?status=bogus").status_code == 400
    assert admin.get("/api/overview?client_id=abc").status_code == 422


def test_api_overview_empty_db(admin):
    d = admin.get("/api/overview").json()
    assert d["nodes"] == [] and d["clients"] == [] and d["kpis"]["risk_index"] == 0


def test_vendored_threejs_assets_served_under_strict_csp(admin):
    for name in ("three.module.js", "OrbitControls.js"):
        r = admin.get(f"/static/vendor/{name}")
        assert r.status_code == 200, name
    orbit = admin.get("/static/vendor/OrbitControls.js").text
    assert "'./three.module.js'" in orbit
    assert "from 'three'" not in orbit and 'from "three"' not in orbit
    mod = admin.get("/static/vendor/three.module.js").text
    if "three.core.js" in mod:
        assert admin.get("/static/vendor/three.core.js").status_code == 200


def test_viewer_can_read_api_overview(app, admin):
    from fastapi.testclient import TestClient
    from webhelpers import csrf, login

    token = csrf(admin, "/settings")
    r = admin.post("/settings/users", data={"username": "view1", "password": "viewer-pass-1234",
                                            "role": "viewer", "csrf_token": token})
    assert r.status_code == 303
    with TestClient(app, follow_redirects=False) as vc:
        assert login(vc, "view1", "viewer-pass-1234").status_code == 303
        assert vc.get("/api/overview").status_code == 200


def test_overview_requires_auth(client):
    r = client.get("/overview")
    assert r.status_code in (303, 401)
    assert r.headers.get("location", "/login").startswith(("/login", "/setup"))


def test_overview_renders_3d_stage_controls_and_strict_csp(admin):
    r = admin.get("/overview")
    assert r.status_code == 200
    t = r.text
    for needle in ('id="overview-canvas"', 'src="/static/overview.js', 'id="overview-seed"',
                   'name="client_id"', 'name="status"', 'id="node-drawer"',
                   'id="telemetry-tooltip"', "data-webgl-fallback", 'id="overview-table"'):
        assert needle in t, needle
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert ' style="' not in t


def test_overview_seed_is_safe_from_script_breakout(app, admin):
    with app.state.session_factory() as s:
        c = Client(name="</script><b>pwn</b>")
        s.add(c)
        s.flush()
        r = Request(client_id=c.id, kind="new", ticket_no="T</script>", requester="r",
                    assessor="a", report_date=date(2026, 1, 1), status="generated")
        s.add(r)
        s.flush()
        s.add(Host(request_id=r.id, name="h", ip="10.9.9.9", sev_counts={"4": 1}, data_gz=b"x"))
        s.commit()
    for path in ("/overview", "/"):
        t = admin.get(path).text
        seed = t.split('id="overview-seed">')[1].split("</script>")[0]
        assert "<b>" not in seed and "pwn" in seed
        assert "</script><b>" not in t


def test_dashboard_includes_3d_risk_widget_and_preserves_requests_table(app, admin):
    _seed(app)
    t = admin.get("/").text
    for needle in ('id="dashboard-3d-canvas"', 'href="/overview"', 'id="overview-seed"',
                   "dashboard_widget.js", "Assessment Requests", "New request",
                   'id="requests-table"'):
        assert needle in t, needle


def test_overview_static_modules_served(admin):
    for name in ("overview.js", "dashboard_widget.js", "telemetry_common.js"):
        r = admin.get(f"/static/{name}")
        assert r.status_code == 200, name


def test_viewer_can_open_overview_page(app, admin):
    from fastapi.testclient import TestClient
    from webhelpers import csrf, login

    token = csrf(admin, "/settings")
    admin.post("/settings/users", data={"username": "view2", "password": "viewer-pass-1234",
                                        "role": "viewer", "csrf_token": token})
    with TestClient(app, follow_redirects=False) as vc:
        assert login(vc, "view2", "viewer-pass-1234").status_code == 303
        assert vc.get("/overview").status_code == 200
