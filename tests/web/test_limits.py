from sqlalchemy import select
from webhelpers import PNG, csrf

from nessus_report.db.models import Client
from nessus_report.web.limits import MB, BodyLimits

_BOUNDARY = "xxBOUNDARYxx"
_MULTIPART = f"multipart/form-data; boundary={_BOUNDARY}"


def _multipart_chunks(total: int, token: str = "x"):
    """A multipart body streamed in 64 KB chunks (no Content-Length => chunked)."""
    yield (f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n"
           f"{token}\r\n--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n"
           f"Big\r\n--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"logo\"; "
           f"filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n").encode() + PNG
    sent = 0
    while sent < total:
        yield b"\x00" * 65536
        sent += 65536
    yield f"\r\n--{_BOUNDARY}--\r\n".encode()


def test_oversized_unauthenticated_upload_with_length_gets_413(client):
    big = PNG + b"\x00" * (13 * MB)
    r = client.post("/clients", data={"name": "x"}, files={"logo": ("a.png", big, "image/png")})
    assert r.status_code == 413


def test_oversized_chunked_body_gets_413_without_auth(client):
    def chunks():
        for _ in range(40):  # 2.5 MB of form data, over the 1 MB default
            yield b"a" * 65536

    r = client.post("/login", content=chunks(),
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_oversized_chunked_multipart_gets_413_when_logged_in(admin, app):
    token = csrf(admin, "/clients/new")
    r = admin.post("/clients", content=_multipart_chunks(13 * MB, token),
                   headers={"content-type": _MULTIPART})
    assert r.status_code == 413
    with app.state.session_factory() as s:
        assert s.scalar(select(Client)) is None


def test_unauthenticated_multipart_rejected_before_reading(client):
    def chunks():
        yield from _multipart_chunks(64 * 1024)
        raise AssertionError("body must not be read")

    r = client.post("/clients", content=chunks(), headers={"content-type": _MULTIPART})
    assert r.status_code == 403


def test_small_multipart_still_works_when_logged_in(admin, app):
    token = csrf(admin, "/clients/new")
    r = admin.post("/clients", data={"name": "Ok", "brand_color": "#112233",
                                     "default_cover": "A", "csrf_token": token},
                   files={"logo": ("a.png", PNG + b"\x00" * (4 * MB), "image/png")})
    assert r.status_code == 303


def test_default_cap_applies_to_other_posts(admin):
    token = csrf(admin, "/clients")
    r = admin.post("/logout", data={"csrf_token": token, "pad": "a" * (2 * MB)})
    assert r.status_code == 413


def test_body_limits_rules():
    limits = BodyLimits(default=1 * MB)
    limits.add(r"/clients(/\d+)?", 12 * MB)
    limits.add(r"/requests(/.*)?", 2048 * MB)
    assert limits.for_path("/clients") == 12 * MB
    assert limits.for_path("/clients/3") == 12 * MB
    assert limits.for_path("/clients/3/inventory/paste") == 1 * MB
    assert limits.for_path("/requests/new") == 2048 * MB
    assert limits.for_path("/logout") == 1 * MB


def test_app_exposes_limits_for_later_routes(app):
    app.state.body_limits.add(r"/requests(/.*)?", 2048 * MB)
    assert app.state.body_limits.for_path("/requests") == 2048 * MB
    assert app.state.body_limits.for_path("/settings") == 6 * MB
    assert app.state.body_limits.for_path("/clients/1/inventory/import") == 6 * MB
