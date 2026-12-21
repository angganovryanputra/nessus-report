"""The app's own logo: topbar mark, favicon and touch icon, served from /static."""

import pytest


@pytest.mark.parametrize("path", ["/static/logo.png", "/static/favicon.png", "/static/apple-touch-icon.png"])
def test_logo_files_are_served_as_png(client, path):
    r = client.get(path)
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/png"
    assert r.content[:8] == b"\x89PNG\r\n\x1a\n"


def test_pages_link_favicon_and_show_logo(client):
    r = client.get("/login", follow_redirects=True)
    assert r.status_code == 200
    html = r.text
    assert 'rel="icon" type="image/png" href="/static/favicon.png' in html
    assert 'rel="apple-touch-icon" href="/static/apple-touch-icon.png' in html
    assert 'class="brand-logo" src="/static/logo.png' in html
