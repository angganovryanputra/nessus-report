import os
import re

import pytest

KEY_COMMANDS = ("/scans/&lt;SCAN_ID&gt;/export", "nessus-report generate", "nessuscli")
# Real client names never belong in the repo, so they come from the environment
# (comma-separated). IPs are always checked: only placeholder addresses may appear.
_TERMS = [t.strip() for t in os.environ.get("NESSUS_FORBIDDEN_TERMS", "").split(",") if t.strip()]
FORBIDDEN = re.compile("|".join(map(re.escape, _TERMS)), re.I) if _TERMS else None
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PLACEHOLDER_IPS = {"0.0.0.0", "127.0.0.1"}


def test_help_requires_login(client):
    r = client.get("/help")
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_default_follows_the_header_language(admin):
    r = admin.get("/help")
    assert r.status_code == 200 and "Create API keys" in r.text and 'lang="en"' in r.text
    admin.cookies.set("ui_lang", "id")
    r = admin.get("/help")
    assert "Membuat API key" in r.text and 'lang="id"' in r.text


def test_lang_en(admin):
    r = admin.get("/help?lang=en")
    assert r.status_code == 200
    assert "Create API keys" in r.text
    assert "Membuat API key" not in r.text
    assert 'lang="en"' in r.text


@pytest.mark.parametrize("value", ["fr", "", "EN", "../x"])
def test_invalid_lang_falls_back(admin, value):
    admin.cookies.set("ui_lang", "id")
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
    page = admin.get(f"/help?lang={lang}").text
    real_ips = {ip for ip in _IP.findall(page)
                if ip not in _PLACEHOLDER_IPS and not ip.startswith("10.0.0.")}
    assert not real_ips
    if FORBIDDEN is not None:
        assert not FORBIDDEN.search(page)


def test_same_anchors_in_both(admin):
    def ids(t):
        return re.findall(r'id="([a-z-]+)"', t)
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
