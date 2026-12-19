import re
from datetime import date

from sqlalchemy import select

from nessus_report.db.models import Client, InventoryEntry, Request
from webhelpers import JPG, PNG, SVG, csrf


def _db(app):
    return app.state.session_factory()


def _create(c, name="Acme", color="#0B6E79", cover="A", logo=None, cover_image=None):
    token = csrf(c, "/clients/new")
    files = {}
    if logo is not None:
        files["logo"] = logo
    if cover_image is not None:
        files["cover_image"] = cover_image
    return c.post("/clients", data={"name": name, "brand_color": color, "default_cover": cover,
                                    "csrf_token": token}, files=files or None)


def _client(app, name="Acme") -> Client:
    with _db(app) as s:
        return s.scalar(select(Client).where(Client.name == name))


# --- validation -------------------------------------------------------------

def test_svg_logo_rejected(admin, app):
    r = _create(admin, logo=("logo.svg", SVG, "image/svg+xml"))
    assert r.status_code == 400
    assert _client(app) is None


def test_svg_disguised_as_png_rejected(admin, app):
    r = _create(admin, logo=("logo.png", SVG, "image/png"))
    assert r.status_code == 400
    assert _client(app) is None


def test_oversized_logo_rejected(admin, app):
    big = PNG + b"\x00" * (5 * 1024 * 1024)
    r = _create(admin, logo=("logo.png", big, "image/png"))
    assert r.status_code == 400
    assert _client(app) is None


def test_bad_brand_colour_and_cover_rejected(admin, app):
    assert _create(admin, color="red").status_code == 400
    assert _create(admin, color="#12345").status_code == 400
    assert _create(admin, color="#123456\n").status_code == 400
    assert _create(admin, cover="Z").status_code == 400
    assert _client(app) is None


def test_blank_and_duplicate_names_rejected(admin, app):
    assert _create(admin, name="   ").status_code == 400
    assert _create(admin).status_code == 303
    assert _create(admin).status_code == 400


def test_client_name_is_escaped(admin):
    _create(admin, name="<script>x</script>")
    page = admin.get("/clients").text
    assert "<script>x</script>" not in page
    assert "&lt;script&gt;x&lt;/script&gt;" in page


# --- CRUD -------------------------------------------------------------------

def test_client_crud_round_trip(admin, app, settings):
    r = _create(admin, logo=("acme.png", PNG, "image/png"), cover="C",
                cover_image=("cover.jpg", JPG, "image/jpeg"))
    assert r.status_code == 303
    c = _client(app)
    assert c.brand_color == "#0B6E79" and c.default_cover == "C"
    assert re.fullmatch(r"[0-9a-f]{32}\.png", c.logo_path)
    assert re.fullmatch(r"[0-9a-f]{32}\.jpg", c.cover_image_path)
    assets = settings.data_dir / "assets"
    assert (assets / c.logo_path).read_bytes() == PNG

    assert "Acme" in admin.get("/clients").text
    assert admin.get(f"/assets/{c.logo_path}").content == PNG

    # update: new colour, keep logo, replace cover image
    token = csrf(admin, f"/clients/{c.id}/edit")
    r = admin.post(f"/clients/{c.id}", data={"name": "Acme Corp", "brand_color": "#aabbcc",
                                             "default_cover": "B", "csrf_token": token},
                   files={"cover_image": ("new.png", PNG, "image/png")})
    assert r.status_code == 303
    c2 = _client(app, "Acme Corp")
    assert (c2.brand_color, c2.default_cover, c2.logo_path) == ("#aabbcc", "B", c.logo_path)
    assert c2.cover_image_path != c.cover_image_path
    assert not (assets / c.cover_image_path).exists()  # old cover removed

    # remove logo
    token = csrf(admin, f"/clients/{c.id}/edit")
    r = admin.post(f"/clients/{c.id}", data={"name": "Acme Corp", "brand_color": "#aabbcc",
                                             "default_cover": "B", "remove_logo": "on",
                                             "csrf_token": token})
    assert r.status_code == 303
    assert _client(app, "Acme Corp").logo_path is None
    assert not (assets / c.logo_path).exists()

    # delete (no requests -> no force needed)
    page = admin.get(f"/clients/{c.id}/delete")
    assert page.status_code == 200
    token = csrf(admin, f"/clients/{c.id}/delete")
    r = admin.post(f"/clients/{c.id}/delete", data={"csrf_token": token})
    assert r.status_code == 303
    assert _client(app, "Acme Corp") is None
    assert not (assets / c2.cover_image_path).exists()


def test_missing_client_is_404(admin):
    assert admin.get("/clients/999/edit").status_code == 404
    assert admin.get("/clients/999/delete").status_code == 404
    assert admin.get("/clients/999/inventory").status_code == 404


def test_delete_client_with_requests_needs_force(admin, app):
    _create(admin)
    c = _client(app)
    with _db(app) as s:
        common = dict(client_id=c.id, ticket_no="T", requester="r", assessor="a",
                      report_date=date(2026, 1, 1), status="generated")
        parent = Request(kind="new", **common)
        s.add(parent)
        s.flush()
        s.add_all([Request(kind="retest", parent_id=parent.id, **common),
                   Request(kind="new", **common)])
        s.commit()
    page = admin.get(f"/clients/{c.id}/delete").text
    assert "3 requests" in page and "1 retest" in page
    token = csrf(admin, f"/clients/{c.id}/delete")
    r = admin.post(f"/clients/{c.id}/delete", data={"csrf_token": token})
    assert r.status_code == 400
    assert _client(app) is not None
    r = admin.post(f"/clients/{c.id}/delete", data={"csrf_token": token, "force": "on"})
    assert r.status_code == 303
    assert _client(app) is None
    with _db(app) as s:
        assert s.scalar(select(Request)) is None


def test_assets_require_login_and_valid_name(admin, client):
    _create(admin, logo=("acme.png", PNG, "image/png"))
    assert admin.get("/assets/..%2Fapp.db").status_code == 404
    assert admin.get("/assets/app.db").status_code == 404
    token = csrf(admin, "/clients")
    admin.post("/logout", data={"csrf_token": token})
    c = _client(admin.app)
    assert client.get(f"/assets/{c.logo_path}").status_code == 303


# --- inventory --------------------------------------------------------------

def _entries(app, client_id):
    with _db(app) as s:
        return {e.ip: e.server_name for e in s.scalars(
            select(InventoryEntry).where(InventoryEntry.client_id == client_id))}


def test_inventory_paste_and_edit(admin, app):
    _create(admin)
    c = _client(app)
    url = f"/clients/{c.id}/inventory"
    token = csrf(admin, url)
    r = admin.post(f"{url}/paste", data={"bulk": "10.0.0.1\tWEB-01\n10.0.0.2, DB-01\njunk\n",
                                         "csrf_token": token})
    assert r.status_code == 303
    assert _entries(app, c.id) == {"10.0.0.1": "WEB-01", "10.0.0.2": "DB-01"}
    page = admin.get(url).text
    assert "WEB-01" in page and "DB-01" in page
    # table edit: rename one, clear one, add one via the blank row
    r = admin.post(url, data={"ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                              "server_name": ["WEB-01b", "", "APP-01"], "csrf_token": token})
    assert r.status_code == 303
    assert _entries(app, c.id) == {"10.0.0.1": "WEB-01b", "10.0.0.3": "APP-01"}


def test_inventory_csv_export_import_idempotent(admin, app):
    _create(admin)
    c = _client(app)
    url = f"/clients/{c.id}/inventory"
    token = csrf(admin, url)
    bulk = ("10.0.0.1\tWEB-01\n10.0.0.2\tDB,01\n10.0.0.3\t=cmd|' /C calc'!A0\n"
            "10.0.0.4\t+SUM(1)\n10.0.0.5\t-x\n10.0.0.6\t@x\n")
    admin.post(f"{url}/paste", data={"bulk": bulk, "csrf_token": token})
    first = admin.get(f"{url}/export")
    assert first.status_code == 200
    rows = first.text.splitlines()
    assert "10.0.0.3,'=cmd|' /C calc'!A0" in rows
    assert {"10.0.0.4,'+SUM(1)", "10.0.0.5,'-x", "10.0.0.6,'@x"} <= set(rows)
    assert first.headers["content-type"].startswith("text/csv")
    assert "attachment" in first.headers["content-disposition"]
    r = admin.post(f"{url}/import", data={"csrf_token": token},
                   files={"file": ("inv.csv", first.content, "text/csv")})
    assert r.status_code == 303
    second = admin.get(f"{url}/export")
    assert second.content == first.content
    assert _entries(app, c.id) == {"10.0.0.1": "WEB-01", "10.0.0.2": "DB,01",
                                   "10.0.0.3": "=cmd|' /C calc'!A0", "10.0.0.4": "+SUM(1)",
                                   "10.0.0.5": "-x", "10.0.0.6": "@x"}


def test_inventory_import_rejects_non_utf8(admin, app):
    _create(admin)
    c = _client(app)
    url = f"/clients/{c.id}/inventory"
    token = csrf(admin, url)
    r = admin.post(f"{url}/import", data={"csrf_token": token},
                   files={"file": ("inv.csv", b"ip,server_name\n\xff\xfe,x\n", "text/csv")})
    assert r.status_code == 400


def _post_text(c, **over):
    data = {"name": "Acme", "brand_color": "#0B6E79", "default_cover": "A",
            "csrf_token": csrf(c, "/clients/new")}
    data.update(over)
    return c.post("/clients", data=data)


def test_client_form_saves_report_text(admin, app):
    r = _post_text(admin, report_title=" Pentest ", footer_text="Foot",
                   doc_number_pattern="VA-{year}-{seq}", default_classification="Restricted")
    assert r.status_code in (200, 303)
    c = _client(app)
    assert (c.report_title, c.footer_text, c.doc_number_pattern, c.default_classification) == (
        "Pentest", "Foot", "VA-{year}-{seq}", "Restricted")
    _post_text(admin, name="Beta", report_title="  ")
    assert _client(app, "Beta").report_title is None
    page = admin.get(f"/clients/{c.id}/edit").text
    for label in ("Report text", "Report title", "Footer line", "Document number pattern",
                  "Default classification"):
        assert label in page


def test_client_form_rejects_bad_pattern(admin, app):
    r = _post_text(admin, doc_number_pattern="{client}")
    assert r.status_code == 400
    assert "Use only {year}, {ticket}, {ip} and {seq} in the document number pattern." in r.text.replace("&#123;", "{").replace("&#125;", "}")
    assert _client(app) is None


# --- cover preview ----------------------------------------------------------

def _csp(r):
    return r.headers["content-security-policy"]


def test_cover_preview_route_headers(admin, app):
    _create(admin)
    c = _client(app)
    r = admin.get(f"/clients/{c.id}/cover-preview?cover=B")
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "SAMEORIGIN"
    assert "frame-ancestors 'self'" in _csp(r)
    assert "script-src" not in _csp(r)
    assert "style-src 'unsafe-inline'" in _csp(r)
    assert "cover-b" in r.text and "10.0.0.10" in r.text and "SAMPLE-01" in r.text
    other = admin.get("/clients")
    assert other.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in _csp(other)


def test_cover_preview_invalid_cover_uses_client_default(admin, app):
    _create(admin, cover="C")
    c = _client(app)
    r = admin.get(f"/clients/{c.id}/cover-preview?cover=Z")
    assert r.status_code == 200 and "cover-c" in r.text


def test_cover_preview_uses_client_title(admin, app):
    _create(admin)
    c = _client(app)
    with _db(app) as s:
        s.get(Client, c.id).report_title = "Pentest Summary"
        s.commit()
    r = admin.get(f"/clients/{c.id}/cover-preview")
    assert "Pentest Summary" in r.text


def test_cover_preview_requires_login(admin, app, client):
    _create(admin)
    c = _client(app)
    from fastapi.testclient import TestClient
    with TestClient(app, follow_redirects=False) as anon:
        r = anon.get(f"/clients/{c.id}/cover-preview")
    assert r.status_code in (303, 401)
    assert "cover-" not in r.text


def test_cover_preview_unknown_client_404(admin):
    assert admin.get("/clients/999/cover-preview").status_code == 404


def test_client_form_embeds_preview_only_when_editing(admin, app):
    _create(admin)
    c = _client(app)
    edit = admin.get(f"/clients/{c.id}/edit").text
    assert f'/clients/{c.id}/cover-preview' in edit and 'title="Cover preview"' in edit
    assert "/static/client.js" in edit
    assert "cover-preview" not in admin.get("/clients/new").text


def test_cover_preview_accepts_valid_color_and_rejects_bad_color(admin, app):
    _create(admin, color="#0B6E79")
    c = _client(app)
    ok = admin.get(f"/clients/{c.id}/cover-preview?cover=H&color=%23112233")
    assert ok.status_code == 200 and "cover-h" in ok.text and "#112233" in ok.text
    for bad in ("bad", "%23GGGGGG", "%2312345", "%23112233%0A"):
        r = admin.get(f"/clients/{c.id}/cover-preview?cover=H&color={bad}")
        assert r.status_code == 200
        assert "--brand:#0B6E79" in r.text and "--brand:bad" not in r.text and "GGGGGG" not in r.text
        assert "#112233" not in r.text
