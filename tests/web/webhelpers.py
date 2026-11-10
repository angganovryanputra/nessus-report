import re

from fastapi.testclient import TestClient

KEY = "test-secret-key-0123456789abcdef-xyz"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 64
SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'

_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


def csrf(client: TestClient, path: str) -> str:
    r = client.get(path)
    assert r.status_code == 200, (path, r.status_code)
    m = _CSRF.search(r.text)
    assert m, f"no csrf token on {path}"
    return m.group(1)


def do_setup(client: TestClient, username="admin", password="correct horse battery") -> None:
    token = csrf(client, "/setup")
    r = client.post("/setup", data={"username": username, "password": password,
                                    "confirm": password, "csrf_token": token})
    assert r.status_code == 303, r.text


def login(client: TestClient, username: str, password: str):
    token = csrf(client, "/login")
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token})
