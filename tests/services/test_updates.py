import logging

import httpx
import pytest

from fake_ghcr import CDN, REPO, FakeGhcr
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


def test_behind_when_registry_revision_differs():
    ghcr = FakeGhcr(SHA_NEW)
    st = check_latest(_settings(), _client(ghcr), BUILD)
    assert st.behind is True and st.latest_sha == SHA_NEW and st.error is None
    assert st.latest_version == "1.3.0" and st.latest_date == "2026-03-03T00:00:00Z"
    token = ghcr.calls[0]
    assert token.url.path == "/token"
    assert token.url.params["scope"] == f"repository:{REPO}:pull"
    assert token.url.params["service"] == "ghcr.io"
    assert "authorization" not in token.headers  # anonymous for a public image
    assert all(r.headers["user-agent"] == "nessus-report-updater" for r in ghcr.calls)


def test_index_picks_linux_amd64_and_skips_attestations():
    ghcr = FakeGhcr(SHA_NEW, index=True)
    check_latest(_settings(), _client(ghcr), BUILD)
    assert ghcr.paths() == [
        "ghcr.io/token",
        f"ghcr.io/v2/{REPO}/manifests/latest",
        f"ghcr.io/v2/{REPO}/manifests/sha256:amd64",
        f"ghcr.io/v2/{REPO}/blobs/sha256:config",
        f"{CDN}/ghcr1/blobs/sha256:config",
    ]
    accept = ghcr.calls[1].headers["accept"]
    for media in ("application/vnd.oci.image.index.v1+json",
                  "application/vnd.docker.distribution.manifest.list.v2+json",
                  "application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json"):
        assert media in accept


def test_single_manifest_goes_straight_to_config():
    ghcr = FakeGhcr(SHA_NEW, index=False)
    st = check_latest(_settings(), _client(ghcr), BUILD)
    assert st.behind is True
    assert f"ghcr.io/v2/{REPO}/manifests/sha256:amd64" not in ghcr.paths()


def test_bearer_is_not_sent_to_the_blob_cdn():
    ghcr = FakeGhcr(SHA_NEW)
    check_latest(_settings(github_token="ghp_secret"), _client(ghcr), BUILD)
    cdn = [r for r in ghcr.calls if r.url.host == CDN]
    assert cdn and "authorization" not in cdn[0].headers


def test_up_to_date():
    st = check_latest(_settings(), _client(FakeGhcr(SHA_OLD)), BUILD)
    assert st.behind is False and st.error is None


def test_stable_channel_reads_the_stable_tag():
    ghcr = FakeGhcr(SHA_NEW, version="1.3.0")
    st = check_latest(_settings(image_tag="stable"), _client(ghcr), BUILD)
    assert st.behind is True and st.latest_version == "1.3.0"
    assert f"ghcr.io/v2/{REPO}/manifests/stable" in ghcr.paths()
    assert not any("api.github.com" in p for p in ghcr.paths())
    updates.clear_cache()
    st = check_latest(_settings(image_tag="stable"), _client(FakeGhcr(SHA_OLD, "1.2.0")), BUILD)
    assert st.behind is False


def test_github_token_is_sent_as_basic_auth_to_the_token_endpoint():
    ghcr = FakeGhcr(SHA_NEW)
    check_latest(_settings(github_token="ghp_secret"), _client(ghcr), BUILD)
    user, password = ghcr.basic_auth(ghcr.calls[0])
    assert user and password == "ghp_secret"
    # The PAT itself only goes to the token endpoint, never to the manifest or blob calls.
    assert all("ghp_secret" not in str(r.headers) for r in ghcr.calls[1:])


def test_token_401_without_github_token_explains_private_image():
    st = check_latest(_settings(), _client(FakeGhcr(SHA_NEW, token_status=401)), BUILD)
    assert st.behind is None and "GITHUB_TOKEN" in st.error and "read:packages" in st.error


def test_token_401_with_github_token_says_it_was_rejected():
    st = check_latest(_settings(github_token="ghp_secret"),
                      _client(FakeGhcr(SHA_NEW, token_status=401)), BUILD)
    assert st.behind is None and "rejected GITHUB_TOKEN" in st.error
    assert "ghp_secret" not in st.error


@pytest.mark.parametrize("labels", [{}, {"org.opencontainers.image.version": "1.3.0"}, None])
def test_missing_revision_label_is_an_error(labels):
    ghcr = FakeGhcr(SHA_NEW, labels=labels if labels is not None else {})
    if labels is None:
        ghcr._labels = lambda: None  # config without any Labels at all
    st = check_latest(_settings(), _client(ghcr), BUILD)
    assert st.behind is None and st.error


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
    lambda r: httpx.Response(403, json={"errors": []}),
    lambda r: httpx.Response(500),
    lambda r: httpx.Response(200, content=b"not json"),
    lambda r: httpx.Response(200, json={"unexpected": 1}),
    lambda r: httpx.Response(200, json=["a list"]),
])
def test_failures_set_error_and_never_raise(handler):
    st = check_latest(_settings(), _client(handler), BUILD)
    assert st.error and st.behind is None


def test_index_without_amd64_is_an_error():
    ghcr = FakeGhcr(SHA_NEW)
    real = ghcr.__call__

    def h(request):
        resp = real(request)
        if request.url.path.endswith("/manifests/latest"):
            data = resp.json()
            data["manifests"] = [m for m in data["manifests"] if m["digest"] != "sha256:amd64"]
            return httpx.Response(200, json=data)
        return resp
    st = check_latest(_settings(), _client(h), BUILD)
    assert st.error and st.behind is None


def test_request_timeout_is_five_seconds():
    seen = []
    ghcr = FakeGhcr(SHA_OLD)

    def h(request):
        seen.append(request.extensions["timeout"])
        return ghcr(request)
    check_latest(_settings(), _client(h), BUILD)
    assert len(seen) == 5
    assert all(t["read"] == 5.0 and t["connect"] == 5.0 for t in seen)


def test_results_are_cached_including_failures():
    ghcr = FakeGhcr(SHA_NEW)
    c = _client(ghcr)
    check_latest(_settings(), c, BUILD)
    n = len(ghcr.calls)
    check_latest(_settings(), c, BUILD)
    assert len(ghcr.calls) == n
    updates.clear_cache()
    check_latest(_settings(), c, BUILD)
    assert len(ghcr.calls) == 2 * n
    updates.clear_cache()
    calls = []

    def bad(request):
        calls.append(1)
        return httpx.Response(500)
    check_latest(_settings(), _client(bad), BUILD)
    check_latest(_settings(), _client(bad), BUILD)
    assert len(calls) == 1


def test_trigger_posts_with_bearer():
    calls = []

    def h(request):
        calls.append(request)
        raise httpx.RemoteProtocolError("restarting")
    assert trigger_update(_settings(updater_token="tok"), _client(h)) == "started"
    assert str(calls[0].url) == "http://updater:8080/v1/update"
    assert calls[0].method == "POST"
    assert calls[0].headers["authorization"] == "Bearer tok"


def test_trigger_fast_2xx_means_no_change():
    assert trigger_update(_settings(updater_token="tok"),
                          _client(lambda r: httpx.Response(200, json={}))) == "no_change"


def test_trigger_refuses_without_token():
    def h(request):
        raise AssertionError("must not call the updater")
    with pytest.raises(UpdateError):
        trigger_update(_settings(), _client(h))


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("x"), httpx.RemoteProtocolError("reset"),
                                 httpx.ReadError("eof")])
def test_trigger_treats_cut_connection_as_started(exc):
    def h(request):
        raise exc
    assert trigger_update(_settings(updater_token="tok"), _client(h)) == "started"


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
    check_latest(s, _client(FakeGhcr(SHA_NEW, token_status=401)), BUILD)
    updates.clear_cache()
    check_latest(s, _client(FakeGhcr(SHA_NEW)), BUILD)
    with pytest.raises(UpdateError) as e:
        trigger_update(s, _client(lambda r: httpx.Response(401)))
    assert "UPD-SECRET-123" not in str(e.value)
    for secret in ("UPD-SECRET-123", "GH-SECRET-456"):
        assert secret not in caplog.text
