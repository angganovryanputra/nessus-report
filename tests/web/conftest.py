import pytest
from fastapi.testclient import TestClient

from nessus_report.config import Settings
from nessus_report.web.app import create_app
from webhelpers import do_setup


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key="test-secret", data_dir=tmp_path / "data")


@pytest.fixture
def app(settings):
    return create_app(settings, start_background=False)


@pytest.fixture
def client(app):
    with TestClient(app, follow_redirects=False) as c:
        yield c


@pytest.fixture
def admin(client):
    """Client logged in as the first (admin) user."""
    do_setup(client)
    return client
