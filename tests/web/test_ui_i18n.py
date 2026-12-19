"""Header language switch: the whole web UI, flash messages and JS strings follow it."""
from nessus_report.web.i18n import ID, safe_next, translate_message, ui_text


def test_switch_sets_cookie_and_returns_to_the_page(admin):
    r = admin.get("/ui-lang/id", params={"next": "/clients?q=x"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/clients?q=x"
    assert "ui_lang=id" in r.headers["set-cookie"]


def test_switch_refuses_offsite_redirects(admin):
    for bad in ("//evil.example", "https://evil.example", "/\\evil", ""):
        r = admin.get("/ui-lang/id", params={"next": bad}, follow_redirects=False)
        assert r.headers["location"] == "/"
    assert safe_next("/requests/1") == "/requests/1"


def test_unknown_language_is_ignored(admin):
    r = admin.get("/ui-lang/fr", follow_redirects=False)
    assert "set-cookie" not in r.headers


def test_pages_render_in_indonesian(admin):
    admin.cookies.set("ui_lang", "id")
    r = admin.get("/")
    assert 'lang="id"' in r.text and "Dasbor" in r.text and "Request baru" in r.text
    assert 'id="ui-strings"' in r.text and "Belum ada file dipilih." in r.text
    r = admin.get("/clients")
    assert "Tambah klien" in r.text
    r = admin.get("/settings")
    assert "Pengaturan Sistem" in r.text


def test_english_is_unchanged_by_default(admin):
    r = admin.get("/")
    assert "Dashboard" in r.text and "Dasbor" not in r.text and 'lang="en"' in r.text


def test_signed_out_pages_have_the_switch(client):
    r = client.get("/login", follow_redirects=True)  # /setup on an empty database
    assert 'href="/ui-lang/id?next=' in r.text


def test_messages_with_values_are_translated():
    assert translate_message("Client Acme <b> saved.", "id") == "Klien Acme <b> disimpan."
    assert translate_message("Generating 3 reports.", "id") == "Membuat 3 laporan."
    assert translate_message("Settings saved.", "id") == "Pengaturan disimpan."
    assert translate_message("Something new.", "id") == "Something new."
    assert translate_message("Settings saved.", "en") == "Settings saved."


def test_template_values_are_escaped_and_plurals_follow_the_count():
    assert str(ui_text("Delete {name}?", "en", name="<x>")) == "Delete &lt;x&gt;?"
    assert str(ui_text("Also delete the {n} request(s)", "en", n=1)) == "Also delete the 1 request"
    assert str(ui_text("Also delete the {n} request(s)", "en", n=3)) == "Also delete the 3 requests"
    assert str(ui_text("Also delete the {n} request(s)", "id", n=3)) == "Hapus juga 3 request tersebut"


def test_catalog_has_no_per_wording():
    # House style for Indonesian copy: no "per <noun>" phrasing.
    import re
    assert not [v for v in ID.values() if re.search(r"\bper\s", v, re.I)]


def _inline_scripts(html):
    import re
    return [m for m in re.findall(r"<script\b([^>]*)>", html)
            if "src=" not in m and 'type="application/json"' not in m]


def test_topbar_has_overview_link_and_theme_toggle_without_inline_scripts(admin):
    r = admin.get("/")
    assert 'href="/overview"' in r.text and "3D Overview" in r.text
    assert "data-theme-toggle" in r.text and 'aria-pressed="false"' in r.text
    assert not _inline_scripts(r.text)
    head = r.text.split("</head>")[0]
    assert '<script src="/static/theme.js' in head  # theme applied before first paint
    assert " style=" not in r.text.split("<header", 1)[1].split("</header>")[0]
    admin.cookies.set("ui_lang", "id")
    r = admin.get("/")
    nav = r.text.split("</header>")[0]
    assert "Ikhtisar 3D" in nav and "3D Overview" not in nav
    assert not _inline_scripts(r.text)


def test_theme_script_is_served_as_javascript(client):
    r = client.get("/static/theme.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
