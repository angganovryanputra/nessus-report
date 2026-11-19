from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker

from nessus_report.db.models import Base

SessionLocal = sessionmaker(autoflush=False, expire_on_commit=False)


BUSY_TIMEOUT_MS = 30_000


def make_engine(db_path: Path, busy_timeout_ms: int = BUSY_TIMEOUT_MS) -> Engine:
    engine = create_engine(f"sqlite:///{Path(db_path).as_posix()}",
                           connect_args={"timeout": busy_timeout_ms / 1000})

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        cur.close()

    return engine


# Columns added after the first release: (table, column, DDL type). create_all() does not
# alter existing tables, so they are added here on start.
_ADDED_COLUMNS = (
    ("reports", "started_at", "DATETIME"),
    ("requests", "nessus_history_id", "INTEGER"),
    ("hosts", "sev_counts", "JSON"),
    ("clients", "report_title", "VARCHAR(200)"),
    ("clients", "footer_text", "VARCHAR(300)"),
    ("clients", "doc_number_pattern", "VARCHAR(200)"),
    ("clients", "default_classification", "VARCHAR(50)"),
)


def _migrate(engine: Engine) -> None:
    insp = inspect(engine)
    with engine.begin() as conn:
        for table, column, ddl in _ADDED_COLUMNS:
            if column not in {c["name"] for c in insp.get_columns(table)}:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)
    _migrate(engine)
    SessionLocal.configure(bind=engine)
