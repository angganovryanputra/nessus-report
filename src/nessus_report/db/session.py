from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import sessionmaker

from nessus_report.db.models import Base

SessionLocal = sessionmaker(autoflush=False, expire_on_commit=False)


def make_engine(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{Path(db_path).as_posix()}", connect_args={"timeout": 30})

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()

    return engine


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)
    SessionLocal.configure(bind=engine)
