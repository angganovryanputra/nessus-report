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
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        cur.execute("PRAGMA temp_store=MEMORY")
        cur.execute("PRAGMA cache_size=-32000")
        cur.execute("PRAGMA mmap_size=268435456")
        cur.execute("PRAGMA journal_size_limit=67108864")
        cur.close()

    return engine


# Columns added after the first release: (table, column, DDL type). create_all() does not
# alter existing tables, so they are added here on start.
_ADDED_COLUMNS = (
    ("users", "role", "VARCHAR(20)"),
    ("reports", "started_at", "DATETIME"),
    ("requests", "nessus_history_id", "INTEGER"),
    ("requests", "report_language", "VARCHAR(8)"),
    ("requests", "cover_color", "VARCHAR(20)"),
    ("requests", "rollup_pdf_path", "VARCHAR(500)"),
    ("requests", "details_updated_at", "DATETIME"),
    ("hosts", "sev_counts", "JSON"),
    ("clients", "report_title", "VARCHAR(200)"),
    ("clients", "footer_text", "VARCHAR(300)"),
    ("clients", "doc_number_pattern", "VARCHAR(200)"),
    ("clients", "default_classification", "VARCHAR(50)"),
    ("clients", "report_language", "VARCHAR(8)"),
)

_INDEXES = (
    "CREATE INDEX IF NOT EXISTS ix_requests_parent_id ON requests(parent_id)",
    "CREATE INDEX IF NOT EXISTS ix_requests_created_at ON requests(created_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS ix_hosts_request_ip ON hosts(request_id, ip)",
    "CREATE INDEX IF NOT EXISTS ix_reports_host_status ON reports(host_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_audit_events_created_at ON audit_events(created_at DESC, id DESC)",
)


def _migrate(engine: Engine) -> None:
    insp = inspect(engine)
    with engine.begin() as conn:
        for table, column, ddl in _ADDED_COLUMNS:
            if column not in {c["name"] for c in insp.get_columns(table)}:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
        for ddl in _INDEXES:
            conn.execute(text(ddl))
        conn.execute(text(
            "UPDATE users SET role = CASE WHEN is_admin THEN 'admin' ELSE 'operator' END "
            "WHERE role IS NULL OR role = ''"
        ))


def init_db(engine: Engine) -> None:
    insp = inspect(engine)
    if not insp.get_table_names():
        with engine.begin() as conn:
            conn.execute(text("PRAGMA auto_vacuum=INCREMENTAL"))
    Base.metadata.create_all(engine)
    _migrate(engine)
    SessionLocal.configure(bind=engine)
