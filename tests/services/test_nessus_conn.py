import json

import pytest

from nessus_report.config import Settings
from nessus_report.db.models import Setting
from nessus_report.db.session import SessionLocal, init_db, make_engine
from nessus_report.services.nessus_conn import (
    SETTING_KEY,
    clear_conn,
    conn_status,
    key_hint,
    resolve_conn,
    save_conn,
)

KEY = "k" * 40


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key=KEY, data_dir=tmp_path)


@pytest.fixture
def session(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    with SessionLocal(bind=engine) as s:
        yield s
    engine.dispose()


def test_roundtrip_db(session, settings):
    save_conn(session, settings, "https://n:8834/", "AK1234", "SK5678", True)
    session.commit()
    c = resolve_conn(session, settings)
    assert (c.url, c.access_key, c.secret_key, c.verify, c.source) == ("https://n:8834", "AK1234", "SK5678", True, "db")
    raw = session.get(Setting, SETTING_KEY).value
    assert "AK1234" not in json.dumps(raw) and "SK5678" not in json.dumps(raw)
    assert key_hint(session, settings) == "1234"


def test_env_wins_over_db(session, settings):
    save_conn(session, settings, "https://db", "A", "S", False)
    session.commit()
    env = settings.model_copy(update={"nessus_url": "https://env", "nessus_access_key": "EA", "nessus_secret_key": "ES"})
    assert resolve_conn(session, env).source == "env" and resolve_conn(session, env).url == "https://env"
    assert conn_status(session, env) == "env"


def test_decrypt_with_other_key_returns_none(session, settings):
    save_conn(session, settings, "https://n", "A", "S", False)
    session.commit()
    other = settings.model_copy(update={"secret_key": "another-secret-key-0123456789abcdef"})
    assert resolve_conn(session, other) is None
    assert conn_status(session, other) == "unreadable"


def test_none_when_unset(session, settings):
    assert resolve_conn(session, settings) is None and conn_status(session, settings) == "none"
    assert key_hint(session, settings) is None


def test_clear(session, settings):
    save_conn(session, settings, "https://n", "A", "S", False)
    clear_conn(session)
    session.commit()
    assert resolve_conn(session, settings) is None
