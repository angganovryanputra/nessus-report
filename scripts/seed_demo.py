"""Seed static default users (and optional demo client/scan) into local SQLite storage.

Usage:
    python scripts/seed_demo.py [--with-demo]
"""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from make_demo_scan import demo_scan  # noqa: E402
from nessus_report.config import Settings  # noqa: E402
from nessus_report.db.models import Client, Request  # noqa: E402
from nessus_report.db.session import init_db, make_engine  # noqa: E402
from nessus_report.services.ingest import ingest_file  # noqa: E402
from nessus_report.services.users import ensure_seed_users  # noqa: E402

STATIC_ADMIN = ("admin", "AdminPGNCOM#2026")
STATIC_OPERATOR = ("operator", "OperatorPGNCOM#2026")


def _resolve_settings(data_dir_arg: str | None) -> Settings:
    env_path = ROOT / ".env"
    s = Settings(_env_file=env_path if env_path.is_file() else None)
    if data_dir_arg:
        s.data_dir = Path(data_dir_arg)
    elif str(s.data_dir) == "/data" and not Path("/data").exists():
        s.data_dir = ROOT / "data"
    if not s.default_admin_user or not s.default_admin_password:
        s.default_admin_user, s.default_admin_password = STATIC_ADMIN
    if not s.default_operator_user or not s.default_operator_password:
        s.default_operator_user, s.default_operator_password = STATIC_OPERATOR
    return s


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed static accounts and optional demo data.")
    parser.add_argument("--with-demo", action="store_true", help="Also import synthetic demo scan.")
    parser.add_argument("--data-dir", default=None, help="Override DATA_DIR path.")
    args = parser.parse_args()

    settings = _resolve_settings(args.data_dir)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    (settings.data_dir / "tmp").mkdir(parents=True, exist_ok=True)

    engine = make_engine(settings.data_dir / "app.db")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    with SessionLocal() as session:
        created = ensure_seed_users(session, settings)
        if created:
            print(f"Created static user(s): {', '.join(created)}")
        else:
            print("Static users already exist (left untouched).")

        if args.with_demo:
            client = session.scalar(select(Client).where(Client.name == "PT Contoh Nusantara"))
            if client is None:
                client = Client(
                    name="PT Contoh Nusantara",
                    brand_color="#007CB0",
                    default_cover="D",
                    report_language="id",
                    default_classification="Confidential",
                    footer_text="Confidential — PT PGAS Telekomunikasi Nusantara (PGNCOM)",
                )
                session.add(client)
                session.flush()
            existing_req = session.scalar(
                select(Request).where(Request.client_id == client.id, Request.ticket_no == "VA-2026-DEMO-01")
            )
            if existing_req is None:
                req = Request(
                    client_id=client.id,
                    kind="new",
                    ticket_no="VA-2026-DEMO-01",
                    requester="Divisi Infrastruktur TI",
                    assessor="Security Operations PGNCOM",
                    report_date=date.today(),
                    classification="Confidential",
                    cover="D",
                    report_language="id",
                    status="draft",
                )
                session.add(req)
                session.commit()
                demo_path = settings.data_dir / "tmp" / "seed-demo.nessus"
                demo_path.write_text(demo_scan(), encoding="utf-8")
                res = ingest_file(session, req.id, demo_path, settings)
                if res.hosts <= 0:
                    raise RuntimeError("Demo scan ingest produced 0 hosts.")
                print(f"Seeded demo request VA-2026-DEMO-01 ({res.hosts} hosts imported).")
            else:
                session.commit()
                print("Demo request VA-2026-DEMO-01 already exists.")

    engine.dispose()


if __name__ == "__main__":
    main()
