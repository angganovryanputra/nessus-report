import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "web"))

from fastapi.testclient import TestClient  # noqa: E402
from webhelpers import KEY  # noqa: E402

from nessus_report.config import Settings  # noqa: E402
from nessus_report.version import get_build_info  # noqa: E402
from nessus_report.web.app import create_app  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.fixture(autouse=True)
def _fresh_cache():
    get_build_info.cache_clear()
    yield
    get_build_info.cache_clear()


def _set_env(monkeypatch):
    monkeypatch.setenv("APP_VERSION", "1.2.3")
    monkeypatch.setenv("GIT_SHA", SHA)
    monkeypatch.setenv("BUILD_DATE", "2026-01-02T03:04:05Z")


def test_env_values_win(monkeypatch):
    _set_env(monkeypatch)
    info = get_build_info()
    assert (info.version, info.commit, info.built_at) == ("1.2.3", SHA, "2026-01-02T03:04:05Z")


def test_fallback_is_dev(monkeypatch):
    for k in ("APP_VERSION", "GIT_SHA", "BUILD_DATE"):
        monkeypatch.delenv(k, raising=False)
    info = get_build_info()
    assert info.commit == "dev"
    assert info.version
    assert info.built_at == ""


def test_blank_env_falls_back(monkeypatch):
    monkeypatch.setenv("GIT_SHA", "  ")
    assert get_build_info().commit == "dev"


def test_is_cached(monkeypatch):
    _set_env(monkeypatch)
    first = get_build_info()
    monkeypatch.setenv("GIT_SHA", "other")
    assert get_build_info() is first


def _client(tmp_path):
    app = create_app(Settings(secret_key=KEY, data_dir=tmp_path / "data"), start_background=False)
    return TestClient(app, follow_redirects=False)


def test_healthz_reports_build(monkeypatch, tmp_path):
    _set_env(monkeypatch)
    with _client(tmp_path) as c:
        r = c.get("/healthz")
    assert r.json() == {"status": "ok", "version": "1.2.3", "commit": SHA}


def test_footer_shows_version_and_short_commit(monkeypatch, tmp_path):
    _set_env(monkeypatch)
    with _client(tmp_path) as c:
        c.get("/healthz")
        r = c.get("/setup")
    assert r.status_code == 200
    assert "v1.2.3 (0123456)" in r.text
    assert SHA not in r.text
