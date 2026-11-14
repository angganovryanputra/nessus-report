import re

import pytest

KEY_COMMANDS = ("/scans/&lt;SCAN_ID&gt;/export", "nessus-report generate", "nessuscli")
FORBIDDEN = re.compile(r"client|10\.0\.|Client Production", re.I)


def test_help_requires_login(client):
    r = client.get("/help")
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_default_is_indonesian(admin):
    r = admin.get("/help")
    assert r.status_code == 200
    assert "Membuat API key" in r.text
    assert 'lang="id"' in r.text


def test_lang_en(admin):
    r = admin.get("/help?lang=en")
    assert r.status_code == 200
    assert "Create API keys" in r.text
    assert "Membuat API key" not in r.text
    assert 'lang="en"' in r.text


@pytest.mark.parametrize("value", ["fr", "", "EN", "../x"])
def test_invalid_lang_falls_back(admin, value):
    r = admin.get("/help", params={"lang": value})
    assert r.status_code == 200
    assert "Membuat API key" in r.text


def test_nav_has_help_link(admin):
    assert 'href="/help"' in admin.get("/").text


def test_language_switch_marks_active(admin):
    en = admin.get("/help?lang=en").text
    assert 'href="/help?lang=id"' in en and 'href="/help?lang=en"' in en
    assert 'aria-current="page"' in en


@pytest.mark.parametrize("lang", ["id", "en"])
def test_key_commands_present(admin, lang):
    text = admin.get(f"/help?lang={lang}").text
    for cmd in KEY_COMMANDS:
        assert cmd in text, cmd


@pytest.mark.parametrize("lang", ["id", "en"])
def test_no_real_data(admin, lang):
    assert not FORBIDDEN.search(admin.get(f"/help?lang={lang}").text)


def test_same_anchors_in_both(admin):
    ids = lambda t: re.findall(r'id="([a-z-]+)"', t)
    assert ids(admin.get("/help").text) == ids(admin.get("/help?lang=en").text)
    assert len(ids(admin.get("/help").text)) >= 9


# --- guards: documented facts must match the code ---------------------------------

def _snippet(name):
    from nessus_report.web.templating import _env
    mod = _env.get_template("help_snippets.html").module
    return getattr(mod, name)()


def test_export_h_is_exported():
    assert 'export H="X-ApiKeys:' in _snippet("api_bash")
    assert "export NESSUS=" in _snippet("api_bash")


def test_documented_cli_flags_exist():
    import inspect
    from nessus_report import cli
    src = inspect.getsource(cli.generate)
    flags = set(re.findall(r"--[a-z][a-z-]*", _snippet("cli_generate") + _snippet("cli_docker")))
    assert flags >= {"--out", "--client-name", "--cover", "--hosts", "--names", "--workers"}
    for f in flags:
        assert f'"{f}"' in src, f


def test_documented_watcher_facts_match_code(admin):
    from nessus_report.integrations.watcher import _DEAD_STATUSES
    from nessus_report.web.app import WATCH_INTERVAL
    text = admin.get("/help?lang=en").text
    assert f"every {int(WATCH_INTERVAL)} seconds" in text
    for s in _DEAD_STATUSES:
        assert f"<code>{s}</code>" in text, s
