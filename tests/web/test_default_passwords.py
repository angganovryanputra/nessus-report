"""Static default passwords for Docker: seeded on first boot, and a reminder until changed."""

import pytest
from fastapi.testclient import TestClient
from webhelpers import KEY, csrf, login

from nessus_report.config import Settings
from nessus_report.services.users import STATIC_DEFAULT_PASSWORDS
from nessus_report.web.app import create_app

ADMIN_PW = STATIC_DEFAULT_PASSWORDS["admin"]
OPERATOR_PW = STATIC_DEFAULT_PASSWORDS["operator"]
REMINDER = "still uses the default password"


@pytest.fixture
def seeded(tmp_path):
    settings = Settings(secret_key=KEY, data_dir=tmp_path / "data",
                        default_admin_user="admin", default_admin_password=ADMIN_PW,
                        default_operator_user="operator", default_operator_password=OPERATOR_PW)
    with TestClient(create_app(settings, start_background=False), follow_redirects=False) as c:
        yield c


def test_static_defaults_meet_the_password_policy():
    assert set(STATIC_DEFAULT_PASSWORDS) == {"admin", "operator"}
    assert all(len(pw) >= 10 for pw in STATIC_DEFAULT_PASSWORDS.values())


@pytest.mark.parametrize("user, pw", [("admin", ADMIN_PW), ("operator", OPERATOR_PW)])
def test_seeded_accounts_sign_in_and_see_the_reminder(seeded, user, pw):
    r = login(seeded, user, pw)
    assert r.status_code == 303 and r.headers["location"] == "/"
    page = seeded.get("/").text
    assert REMINDER in page
    assert 'href="/account/password"' in page


def test_reminder_disappears_after_changing_the_password(seeded):
    login(seeded, "admin", ADMIN_PW)
    token = csrf(seeded, "/account/password")
    r = seeded.post("/account/password", data={
        "current_password": ADMIN_PW, "new_password": "a brand new passphrase",
        "confirm_password": "a brand new passphrase", "csrf_token": token})
    assert r.status_code == 303
    assert REMINDER not in seeded.get("/").text
    seeded.post("/logout", data={"csrf_token": csrf(seeded, "/")})
    login(seeded, "admin", "a brand new passphrase")
    assert REMINDER not in seeded.get("/").text


def test_no_reminder_for_a_custom_password(admin):
    assert REMINDER not in admin.get("/").text
