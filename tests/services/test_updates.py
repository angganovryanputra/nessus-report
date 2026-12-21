import logging

import httpx
import pytest

from nessus_report.config import Settings
from nessus_report.services import updates
from nessus_report.services.updates import UpdateError, check_latest, trigger_update
from nessus_report.version import BuildInfo

SHA_OLD = "a" * 40
SHA_NEW = "b" * 40
BUILD = BuildInfo(version="1.2.0", commit=SHA_OLD, built_at="2026-01-01")


@pytest.fixture(autouse=True)
def _fresh_cache():
    updates.clear_cache()
    yield
    updates.clear_cache()


def _settings(**kw):
    return Settings(secret_key="k" * 32, **kw)


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _commit_handler(sha, calls=None):
    def h(request):
        if calls is not None:
            calls.append(request)
        return httpx.Response(200, json={"sha": sha, "commit": {"committer": {"date": "2026-02-02T00:00:00Z"}}})
    return h


def test_behind_when_latest_commit_differs():
    calls = []
    st = check_latest(_settings(), _client(_commit_handler(SHA_NEW, calls)), BUILD)
    assert st.behind is True and st.latest_sha == SHA_NEW and st.error is None
    assert st.latest_date == "2026-02-02T00:00:00Z"
    req = calls[0]
    assert str(req.url) == "https://api.github.com/repos/angganovryanputra/nessus-report/commits/main"
    assert req.headers["accept"] == "application/vnd.github+json"
    assert req.headers["user-agent"] == "nessus-report-updater"
    assert "authorization" not in req.headers


def test_up_to_date():
    st = check_latest(_settings(), _client(_commit_handler(SHA_OLD)), BUILD)
    assert st.behind is False and st.error is None


def test_github_token_sent_only_when_set():
    calls = []
    check_latest(_settings(github_token="ghp_secret"), _client(_commit_handler(SHA_NEW, calls)), BUILD)
    assert calls[0].headers["authorization"] == "Bearer ghp_secret"


def test_stable_channel_compares_release_tag():
    def h(request):
        assert str(request.url).endswith("/releases/latest")
        return httpx.Response(200, json={"tag_name": "v1.3.0", "published_at": "2026-03-03T00:00:00Z"})
    st = check_latest(_settings(image_tag="stable"), _client(h), BUILD)
    assert st.behind is True and st.latest_label == "v1.3.0"
    updates.clear_cache()
    st = check_latest(_settings(image_tag="stable"), _client(
        lambda r: httpx.Response(200, json={"tag_name": "v1.2.0"})), BUILD)
    assert st.behind is False


@pytest.mark.parametrize("tag", ["sha-abc1234", "1.2.0"])
def test_pinned_tag_makes_no_request(tag):
    def h(request):
        raise AssertionError("no network for a pinned tag")
    st = check_latest(_settings(image_tag=tag), _client(h), BUILD)
    assert st.state == "pinned" and st.behind is None and tag in st.note


def test_disabled_makes_no_request():
    def h(request):
        raise AssertionError("no network when disabled")
    st = check_latest(_settings(update_check=False), _client(h), BUILD)
    assert st.state == "disabled" and st.error is None


def test_dev_build_makes_no_request():
    def h(request):
        raise AssertionError("no network for a dev build")
    st = check_latest(_settings(), _client(h), BuildInfo("0.0.0", "dev", ""))
    assert st.state == "dev" and st.behind is None


@pytest.mark.parametrize("handler", [
    lambda r: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
    lambda r: httpx.Response(403, json={"message": "rate limited"}),
    lambda r: httpx.Response(500),
    lambda r: httpx.Response(200, content=b"not json"),
    lambda r: httpx.Response(200, json={"unexpected": 1}),
])
def test_failures_set_error_and_never_raise(handler):
    st = check_latest(_settings(), _client(handler), BUILD)
    assert st.error and st.behind is None


def test_request_timeout_is_five_seconds():
    seen = []

    def h(request):
        seen.append(request.extensions["timeout"])
        return httpx.Response(200, json={"sha": SHA_OLD, "commit": {"committer": {}}})
    check_latest(_settings(), _client(h), BUILD)
    assert seen[0]["read"] == 5.0 and seen[0]["connect"] == 5.0


def test_results_are_cached_including_failures():
    calls = []
    c = _client(_commit_handler(SHA_NEW, calls))
    check_latest(_settings(), c, BUILD)
    check_latest(_settings(), c, BUILD)
    assert len(calls) == 1
    updates.clear_cache()
    check_latest(_settings(), c, BUILD)
    assert len(calls) == 2
    updates.clear_cache()
    n = []

    def bad(request):
        n.append(1)
        return httpx.Response(500)
    check_latest(_settings(), _client(bad), BUILD)
    check_latest(_settings(), _client(bad), BUILD)
    assert len(n) == 1


def test_trigger_posts_with_bearer():
    calls = []

    def h(request):
        calls.append(request)
        return httpx.Response(200, json={})
    trigger_update(_settings(updater_token="tok"), _client(h))
    assert str(calls[0].url) == "http://updater:8080/v1/update"
    assert calls[0].method == "POST"
    assert calls[0].headers["authorization"] == "Bearer tok"


def test_trigger_refuses_without_token():
    def h(request):
        raise AssertionError("must not call the updater")
    with pytest.raises(UpdateError):
        trigger_update(_settings(), _client(h))


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("x"), httpx.RemoteProtocolError("reset")])
def test_trigger_treats_cut_connection_as_started(exc):
    def h(request):
        raise exc
    trigger_update(_settings(updater_token="tok"), _client(h))


def test_trigger_errors():
    def run(handler):
        with pytest.raises(UpdateError) as e:
            trigger_update(_settings(updater_token="tok"), _client(handler))
        return str(e.value)
    assert "unreachable" in run(lambda r: (_ for _ in ()).throw(httpx.ConnectError("x")))
    assert "token" in run(lambda r: httpx.Response(401))
    assert "token" in run(lambda r: httpx.Response(403))
    assert "500" in run(lambda r: httpx.Response(500))


def test_token_never_logged(caplog):
    caplog.set_level(logging.DEBUG)
    s = _settings(updater_token="UPD-SECRET-123", github_token="GH-SECRET-456")
    check_latest(s, _client(lambda r: httpx.Response(500)), BUILD)
    with pytest.raises(UpdateError) as e:
        trigger_update(s, _client(lambda r: httpx.Response(401)))
    assert "UPD-SECRET-123" not in str(e.value)
    for secret in ("UPD-SECRET-123", "GH-SECRET-456"):
        assert secret not in caplog.text
