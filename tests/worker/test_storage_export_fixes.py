from __future__ import annotations

from datetime import date, datetime, timezone
from io import BytesIO
from pathlib import Path

import pytest
from openpyxl import load_workbook
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from nessus_report.config import Settings
from nessus_report.db.models import Base, Client, Host, Report, Request
from nessus_report.db.session import init_db
from nessus_report.engine.models import Finding, HostData
from nessus_report.services import storage
from nessus_report.services.export import export_request_xlsx
from nessus_report.services.generate import zip_request
from nessus_report.services.inventory import InventoryError, import_inventory_csv
from nessus_report.worker import queue


def _session_factory(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", future=True)
    Base.metadata.create_all(engine)
    init_db(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _seed_host(ip: str, findings: list[Finding] | None = None) -> HostData:
    return HostData(
        name=ip,
        ip=ip,
        fqdn="srv.local",
        os="Ubuntu 22.04 LTS",
        scan_start=datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc),
        findings=findings
        if findings is not None
        else [
            Finding(
                plugin_id=500,
                plugin_name="Sample High Finding",
                family="General",
                severity=3,
                port=443,
                protocol="tcp",
                svc_name="www",
                cvss3_base=7.5,
                description="=CMD('calc')",
                solution="\n+HYPERLINK(\"http://bad\", \"click\")",
            )
        ],
    )


def _req(client_id: int, status: str, kind: str = "new", parent_id: int | None = None, ticket_no: str = "T-1") -> Request:
    return Request(
        client_id=client_id,
        kind=kind,
        parent_id=parent_id,
        ticket_no=ticket_no,
        requester="Req",
        assessor="Bob",
        report_date=date(2026, 6, 1),
        status=status,
    )


def test_xlsx_export_strips_control_chars_neutralizes_formulas_and_sets_autofilter(tmp_path):
    _, factory = _session_factory(tmp_path)
    with factory() as s:
        c = Client(name="Acme")
        s.add(c)
        s.flush()
        req = _req(c.id, status="generated")
        s.add(req)
        s.flush()
        bad_finding = Finding(
            plugin_id=9001,
            plugin_name="\n=Bad\x00Name",
            family="General",
            severity=3,
            port=80,
            protocol="tcp",
            svc_name="http",
            cvss3_base=7.5,
            description="desc",
            solution="  @SUM(A1:A2)\x07",
        )
        h = Host(
            request_id=req.id,
            name="10.0.0.5",
            ip="10.0.0.5",
            server_name="web\x01-01",
            selected=True,
            validation_ok=True,
        )
        h.store(_seed_host("10.0.0.5", [bad_finding]))
        s.add(h)
        s.commit()
        rid = req.id

    with factory() as s:
        xlsx_bytes = export_request_xlsx(s, rid)

    wb = load_workbook(BytesIO(xlsx_bytes), data_only=False)
    ws = wb["Findings Tracker"]
    assert ws.auto_filter.ref is not None
    assert ws.auto_filter.ref.startswith("A1:") and ws.auto_filter.ref.endswith("2")
    row_vals = [cell.value for cell in ws[2]]
    assert "'\n=BadName" in row_vals
    assert "'@SUM(A1:A2)" in row_vals
    assert "web-01" in row_vals


def test_retest_multiset_status_counter_in_export(tmp_path):
    _, factory = _session_factory(tmp_path)
    f_shared = Finding(
        plugin_id=101,
        plugin_name="Weak TLS",
        family="General",
        severity=3,
        port=443,
        protocol="tcp",
        svc_name="www",
    )
    with factory() as s:
        c = Client(name="Acme")
        s.add(c)
        s.flush()
        parent = _req(c.id, status="generated", ticket_no="P-1")
        s.add(parent)
        s.flush()
        ph = Host(request_id=parent.id, name="10.0.0.2", ip="10.0.0.2", selected=True, validation_ok=True)
        ph.store(_seed_host("10.0.0.2", [f_shared]))
        s.add(ph)

        retest = _req(c.id, status="generated", kind="retest", parent_id=parent.id, ticket_no="R-1")
        s.add(retest)
        s.flush()
        rh = Host(request_id=retest.id, name="10.0.0.2", ip="10.0.0.2", selected=True, validation_ok=True)
        rh.store(_seed_host("10.0.0.2", [f_shared]))
        s.add(rh)
        s.commit()
        rid = retest.id

    with factory() as s:
        wb = load_workbook(BytesIO(export_request_xlsx(s, rid)), data_only=False)
        ws = wb["Findings Tracker"]
        headers = [c.value for c in ws[1]]
        status_idx = headers.index("Retest Status")
        assert ws[2][status_idx].value == "Still Open"


def test_inventory_csv_validation_and_truncation(tmp_path):
    _, factory = _session_factory(tmp_path)
    with factory() as s:
        c = Client(name="Acme")
        s.add(c)
        s.commit()
        cid = c.id

    with factory() as s:
        with pytest.raises(InventoryError):
            import_inventory_csv(s, cid, "host,label\n10.0.0.1,app\n")
        long_name = "X" * 260
        count = import_inventory_csv(s, cid, f"ip,server_name\n10.0.0.1,{long_name}\n")
        assert count == 1
        s.commit()


def test_cancel_pending_and_revert_cancelled_preserve_running_and_attempts(tmp_path):
    _, factory = _session_factory(tmp_path)
    with factory() as s:
        c = Client(name="Acme")
        s.add(c)
        s.flush()
        req = _req(c.id, status="generating", ticket_no="DOC-Q")
        s.add(req)
        s.flush()
        h1 = Host(request_id=req.id, name="10.0.0.1", ip="10.0.0.1", selected=True, validation_ok=True)
        h2 = Host(request_id=req.id, name="10.0.0.2", ip="10.0.0.2", selected=True, validation_ok=True)
        h1.store(_seed_host("10.0.0.1"))
        h2.store(_seed_host("10.0.0.2"))
        s.add_all([h1, h2])
        s.flush()
        r_run = Report(host_id=h1.id, kind="new", status="running", attempts=2)
        r_pend = Report(host_id=h2.id, kind="new", status="pending", attempts=0)
        s.add_all([r_run, r_pend])
        s.commit()
        req_id, run_id, pend_id = req.id, r_run.id, r_pend.id

    with factory() as s:
        deleted = queue.cancel_pending(s, req_id)
        assert deleted == 1
        assert s.get(Report, pend_id) is None
        running = s.get(Report, run_id)
        assert running is not None and running.status == "running"

        assert queue.revert_cancelled(s, run_id) is True
        s.expire_all()
        reverted = s.get(Report, run_id)
        assert reverted is not None
        assert reverted.status == "pending"
        assert reverted.attempts == 1


def test_zip_request_ignores_archived_none_pdf_and_single_host_regenerates(tmp_path):
    settings = Settings(secret_key="x" * 32, data_dir=tmp_path / "data")
    out_dir = Path(settings.data_dir) / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    _, factory = _session_factory(tmp_path)

    with factory() as s:
        c = Client(name="Acme")
        s.add(c)
        s.flush()
        req = _req(c.id, status="generated", ticket_no="DOC-Z")
        s.add(req)
        s.flush()
        h1 = Host(request_id=req.id, name="10.0.0.1", ip="10.0.0.1", selected=True, validation_ok=True)
        h2 = Host(request_id=req.id, name="10.0.0.2", ip="10.0.0.2", selected=True, validation_ok=True)
        h1.store(_seed_host("10.0.0.1"))
        h2.store(_seed_host("10.0.0.2"))
        s.add_all([h1, h2])
        s.flush()
        pdf1 = out_dir / str(req.id) / "10.0.0.1.pdf"
        pdf2 = out_dir / str(req.id) / "10.0.0.2.pdf"
        pdf1.parent.mkdir(parents=True, exist_ok=True)
        pdf1.write_bytes(b"%PDF-1.4 host1")
        pdf2.write_bytes(b"%PDF-1.4 host2")
        r1 = Report(host_id=h1.id, kind="new", status="done", pdf_path=str(pdf1), size=14)
        r2 = Report(host_id=h2.id, kind="new", status="done", pdf_path=str(pdf2), size=14)
        s.add_all([r1, r2])
        s.commit()
        req_id = req.id

    with factory() as s:
        storage.delete_request_files(s, settings, req_id)
        rows = list(s.scalars(select(Report)).all())
        assert all(r.pdf_path is None and r.status == "archived" for r in rows)

    pdf1.parent.mkdir(parents=True, exist_ok=True)
    pdf1.write_bytes(b"%PDF-1.4 regenerated")
    with factory() as s:
        reports = list(s.scalars(select(Report).order_by(Report.id)).all())
        reports[0].status = "done"
        reports[0].pdf_path = str(pdf1)
        s.commit()
        zpath = zip_request(s, req_id, settings)
        assert zpath is not None and zpath.is_file()
