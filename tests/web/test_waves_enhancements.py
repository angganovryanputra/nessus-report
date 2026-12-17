"""Tests covering Wave 1-4 enhancements (compact models, Cover D & i18n, Web UX, Rollup/Exports/Security)."""
from __future__ import annotations

import io
import sqlite3
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path

from openpyxl import load_workbook
from pypdf import PdfReader
from sqlalchemy import select

from nessus_report.db.models import Client, Host, Report, Request, User
from nessus_report.engine.models import Finding, HostData, ServiceItem
from nessus_report.engine.render.assets import default_consultant_logo_uri
from nessus_report.engine.render.context import ReportContext
from nessus_report.engine.render.html import render_report_html
from nessus_report.engine.analytics import build_summary
from nessus_report.worker import queue
from webhelpers import PNG, csrf, login


def _db(app):
    return app.state.session_factory()


def _make_sample_host_data(ip: str = "10.0.1.10", title: str = "=CMD|calc") -> HostData:
    f1 = Finding(
        plugin_id=210001,
        plugin_name=title,
        family="Local Security Checks",
        severity=4,
        port=443,
        protocol="tcp",
        svc_name="www",
        synopsis="Critical TLS / RCE vulnerability.",
        description="A severe issue.",
        solution="Upgrade package libssl immediately.",
        cves=["CVE-2026-1001"],
        cvss3_base=9.8,
        vpr=9.4,
        kev_date=date(2026, 2, 1),
        exploit_available=True,
    )
    f2 = Finding(
        plugin_id=210002,
        plugin_name="Medium SSH Cipher",
        family="Misc.",
        severity=2,
        port=22,
        protocol="tcp",
        svc_name="ssh",
        synopsis="Weak SSH cipher.",
        solution="Disable CBC ciphers.",
        cvss3_base=5.3,
    )
    return HostData(
        name=ip,
        ip=ip,
        fqdn=f"{ip}.example.internal",
        os="Ubuntu 22.04",
        credentialed=True,
        scan_start=datetime(2026, 11, 9, 10, 0, tzinfo=timezone.utc),
        scan_end=datetime(2026, 11, 9, 10, 15, tzinfo=timezone.utc),
        findings=[f1, f2],
        services=[ServiceItem(22, "tcp", "ssh"), ServiceItem(443, "tcp", "www")],
        raw_counts={4: 1, 2: 1, 0: 2},
    )


def test_compact_service_item_roundtrip_and_legacy_load():
    hd = _make_sample_host_data()
    raw = hd.to_dict()
    assert "svcs" in raw and "services" not in raw
    assert raw["svcs"] == [[22, "tcp", "ssh"], [443, "tcp", "www"]]

    loaded = HostData.from_dict(raw)
    assert loaded.services == [ServiceItem(22, "tcp", "ssh"), ServiceItem(443, "tcp", "www")]

    # Legacy "services" list-of-Findings format still loads transparently
    legacy = dict(raw)
    del legacy["svcs"]
    legacy["services"] = [
        {"plugin_id": 19506, "plugin_name": "Info", "family": "Settings", "severity": 0,
         "port": 80, "protocol": "tcp", "svc_name": "http"}
    ]
    loaded_legacy = HostData.from_dict(legacy)
    assert len(loaded_legacy.services) == 1
    assert (loaded_legacy.services[0].port, loaded_legacy.services[0].svc_name) == (80, "http")


def test_cover_d_and_bilingual_rendering():
    hd = _make_sample_host_data("10.0.2.5", "OpenSSL Buffer Overflow")
    summary = build_summary(hd)
    for lang, expected in [
        ("en", ("Overall Risk Posture", "Remediation SLA Targets", "Appendix D")),
        ("id", ("Postur Risiko Keseluruhan", "Target SLA Remediasi", "Lampiran D")),
    ]:
        ctx = ReportContext(
            consultant_name="PT PGAS Telekomunikasi Nusantara",
            consultant_logo=default_consultant_logo_uri("PGNCOM"),
            client_name="Acme Corp",
            client_logo=None,
            brand_color="#007CB0",
            cover_image=None,
            cover="D",
            doc_number="DOC-001",
            report_date=date(2026, 11, 10),
            report_title=None,
            footer_text=None,
            assessor="SecOps",
            classification="Confidential",
            server_name="APP-01",
            host=hd,
            summary=summary,
            os_family="debian",
            language=lang,
        )
        html = render_report_html(ctx)
        assert "cover-d" in html
        assert f'lang="{lang}"' in html
        for marker in expected:
            assert marker in html


def test_web_language_stale_banner_retry_cancel_exports_rollup_and_rbac(admin, app, settings):
    # Create second non-admin user ("op1") and a client
    tok = csrf(admin, "/settings")
    assert admin.post("/settings/users", data={
        "username": "op1", "password": "operator-pass-123", "csrf_token": tok
    }).status_code == 303

    tok = csrf(admin, "/clients/new")
    r = admin.post("/clients", data={
        "name": "PGN Client",
        "brand_color": "#007CB0",
        "default_cover": "D",
        "report_language": "id",
        "csrf_token": tok,
    }, files={"logo": ("logo.png", PNG, "image/png")})
    assert r.status_code == 303

    with _db(app) as s:
        client = s.scalar(select(Client).where(Client.name == "PGN Client"))
        assert client.default_cover == "D"
        assert client.report_language == "id"
        cid = client.id

    preview = admin.get(f"/clients/{cid}/cover-preview?cover=D&lang=id")
    assert preview.status_code == 200
    assert "cover-d" in preview.text
    assert "Postur Risiko Keseluruhan" in preview.text

    # Seed request with 2 hosts (1 done older report, 1 failed report, 1 pending report? separate via helper)
    with _db(app) as s:
        req = Request(
            client_id=cid,
            kind="new",
            ticket_no="INC-2026-01",
            requester="IT Security",
            assessor="PGNCOM Team",
            report_date=date(2026, 11, 10),
            classification="Confidential",
            cover="D",
            report_language="id",
            status="generated",
        )
        s.add(req)
        s.flush()
        h1 = Host(request_id=req.id, name="h1", ip="10.0.1.10", server_name="=WEB-01", selected=True, validation_ok=True)
        h1.store(_make_sample_host_data("10.0.1.10", "=CMD|calc"))
        h2 = Host(request_id=req.id, name="h2", ip="10.0.1.11", server_name="DB-01", selected=True, validation_ok=True)
        h2.store(_make_sample_host_data("10.0.1.11", "Postgres TLS Issue"))
        s.add_all([h1, h2])
        s.flush()
        out_dir = settings.data_dir / "output" / str(req.id)
        out_dir.mkdir(parents=True, exist_ok=True)
        dummy_pdf = out_dir / "10.0.1.10_WEB-01.pdf"
        dummy_pdf.write_bytes(b"%PDF-1.4 dummy\n")
        s.add(Report(
            host_id=h1.id, kind="new", status="done", pdf_path=str(dummy_pdf),
            size=14, finished_at=datetime(2026, 11, 10, 9, 0, tzinfo=timezone.utc),
        ))
        s.add(Report(host_id=h2.id, kind="new", status="failed", error="transient error"))
        s.commit()
        rid, h2_id = req.id, h2.id

    # Edit request details -> details_updated_at > report.finished_at -> stale_pdfs warning banner
    tok = csrf(admin, f"/requests/{rid}/edit")
    upd = admin.post(f"/requests/{rid}", data={
        "ticket_no": "INC-2026-01",
        "requester": "IT Ops",
        "assessor": "PGNCOM Team",
        "report_date": "2026-11-10",
        "classification": "Confidential",
        "cover": "D",
        "report_language": "en",
        "csrf_token": tok,
    })
    assert upd.status_code == 303
    detail = admin.get(f"/requests/{rid}").text
    assert "Regenerate reports to update the PDF covers and metadata." in detail

    # Retry failed -> moves failed report to pending & request to generating
    tok = csrf(admin, f"/requests/{rid}")
    rf = admin.post(f"/requests/{rid}/retry-failed", data={"csrf_token": tok})
    assert rf.status_code == 303
    with _db(app) as s:
        rep2 = s.scalar(select(Report).where(Report.host_id == h2_id))
        assert rep2.status == "pending"

    # Cancel queue -> drops pending reports and restores status=generated
    cq = admin.post(f"/requests/{rid}/cancel-queue", data={"csrf_token": tok})
    assert cq.status_code == 303
    with _db(app) as s:
        assert s.scalar(select(Report).where(Report.host_id == h2_id)) is None
        assert s.get(Request, rid).status == "generated"

    # Wave 4.2: Excel (.xlsx) & CSV export with formula neutralization
    rx = admin.get(f"/requests/{rid}/export.xlsx")
    assert rx.status_code == 200
    assert "spreadsheetml" in rx.headers["content-type"]
    wb = load_workbook(io.BytesIO(rx.content))
    assert wb.sheetnames == ["Executive Summary", "Findings Tracker"]
    tracker_rows = list(wb["Findings Tracker"].iter_rows(values_only=True))
    assert any(row[1] == "'=WEB-01" and row[4] == "'=CMD|calc" for row in tracker_rows[1:])

    rc = admin.get(f"/requests/{rid}/export.csv")
    assert rc.status_code == 200
    csv_text = rc.content.decode("utf-8-sig")
    assert "'=WEB-01" in csv_text and "'=CMD|calc" in csv_text

    # Wave 4.1: Consolidated Executive Roll-Up PDF + ZIP bundling
    rexe = admin.get(f"/requests/{rid}/executive-pdf")
    assert rexe.status_code == 200
    assert rexe.headers["content-type"] == "application/pdf"
    assert rexe.content.startswith(b"%PDF-")
    reader = PdfReader(io.BytesIO(rexe.content))
    assert len(reader.pages) >= 3
    assert len(reader.outline) >= 1

    rzip = admin.get(f"/requests/{rid}/zip")
    assert rzip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(rzip.content)) as zf:
        names = zf.namelist()
        assert "00_Executive_Summary.pdf" in names
        assert "10.0.1.10_WEB-01.pdf" in names

    # Wave 4.3: Online Backup (admin only)
    rbk = admin.get("/settings/backup")
    assert rbk.status_code == 200
    with zipfile.ZipFile(io.BytesIO(rbk.content)) as bz:
        bnames = bz.namelist()
        assert "app.db" in bnames
        assert any(n.startswith("assets/") for n in bnames)
        assert not any(n.startswith(("uploads/", "output/")) for n in bnames)
        tmp_db = settings.data_dir / "_verify_backup.db"
        tmp_db.write_bytes(bz.read("app.db"))
        con = sqlite3.connect(str(tmp_db))
        try:
            cnt = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            assert cnt == 2
        finally:
            con.close()
        tmp_db.unlink(missing_ok=True)

    # Wave 4.3: Admin resets op1 password & self-service change password invalidates old session
    with _db(app) as s:
        op1 = s.scalar(select(User).where(User.username == "op1"))
        op1_id = op1.id

    tok = csrf(admin, "/settings")
    rr = admin.post(f"/settings/users/{op1_id}/password", data={
        "new_password": "new-reset-password-1", "csrf_token": tok
    })
    assert rr.status_code == 303

    from fastapi.testclient import TestClient
    with TestClient(app, follow_redirects=False) as op_client, TestClient(app, follow_redirects=False) as op_old:
        assert login(op_old, "op1", "new-reset-password-1").status_code == 303
        assert login(op_client, "op1", "new-reset-password-1").status_code == 303

        # RBAC Guardrails: non-admin cannot delete clients, bulk delete files, or download backup
        assert op_client.get(f"/clients/{cid}/delete").status_code == 403
        otok = csrf(op_client, "/clients")
        assert op_client.post(f"/clients/{cid}/delete", data={"csrf_token": otok}).status_code == 403
        assert op_client.post("/storage/delete-files", data={"csrf_token": otok, "request_id": str(rid)}).status_code == 403
        assert op_client.get("/settings/backup").status_code == 403

        # Self-service password change invalidates op_old
        assert op_client.get("/account/password").status_code == 200
        cp = op_client.post("/account/password", data={
            "current_password": "new-reset-password-1",
            "new_password": "brand-new-secret-99",
            "confirm_password": "brand-new-secret-99",
            "csrf_token": csrf(op_client, "/account/password"),
        })
        assert cp.status_code == 303
        # op_client stays authenticated; op_old session tag is invalidated
        assert op_client.get("/clients").status_code == 200
        assert op_old.get("/clients").status_code == 303


def test_retest_rollup_and_exports_cover_id(admin, app, settings):
    tok = csrf(admin, "/clients/new")
    assert admin.post("/clients", data={
        "name": "ID Corp",
        "brand_color": "#0F1E2E",
        "default_cover": "D",
        "report_language": "id",
        "csrf_token": tok,
    }).status_code == 303

    with _db(app) as s:
        cid = s.scalar(select(Client.id).where(Client.name == "ID Corp"))
        p_req = Request(
            client_id=cid, kind="new", ticket_no="VA-BASE",
            requester="Sec", assessor="PGNCOM", report_date=date(2026, 10, 1),
            classification="Confidential", cover="D", report_language="id", status="generated",
        )
        s.add(p_req)
        s.flush()
        ph1 = Host(request_id=p_req.id, name="h1", ip="10.0.5.1", server_name="APP-01", selected=True, validation_ok=True)
        ph1.store(_make_sample_host_data("10.0.5.1", "OpenSSL RCE"))
        ph2 = Host(request_id=p_req.id, name="h2", ip="10.0.5.2", server_name="DB-01", selected=True, validation_ok=True)
        ph2.store(_make_sample_host_data("10.0.5.2", "Postgres Bug"))
        s.add_all([ph1, ph2])
        s.flush()

        c_req = Request(
            client_id=cid, kind="retest", parent_id=p_req.id, ticket_no="VA-RETEST",
            requester="Sec", assessor="PGNCOM", report_date=date(2026, 11, 15),
            classification="Confidential", cover="D", report_language="id", status="imported",
        )
        s.add(c_req)
        s.flush()
        # Only h1 scanned in retest, with f1 fixed (only f2 remains)
        ch1 = Host(request_id=c_req.id, name="h1", ip="10.0.5.1", server_name="APP-01", selected=True, validation_ok=True)
        hd_after = HostData(
            name="10.0.5.1", ip="10.0.5.1", fqdn="10.0.5.1.example.internal", os="Ubuntu 22.04",
            credentialed=True, findings=[_make_sample_host_data("10.0.5.1").findings[1]],
            services=[ServiceItem(22, "tcp", "ssh")], raw_counts={2: 1, 0: 1},
        )
        ch1.store(hd_after)
        s.add(ch1)
        s.commit()
        rid = c_req.id

    rx = admin.get(f"/requests/{rid}/export.xlsx")
    assert rx.status_code == 200
    wb = load_workbook(io.BytesIO(rx.content))
    headers = [c.value for c in next(wb["Findings Tracker"].iter_rows(max_row=1))]
    assert "Retest Status" in headers

    rexe = admin.get(f"/requests/{rid}/executive-pdf")
    assert rexe.status_code == 200
    assert rexe.content.startswith(b"%PDF-")
    reader = PdfReader(io.BytesIO(rexe.content))
    text_all = "\n".join(p.extract_text() or "" for p in reader.pages)
    assert "VERIFIKASI RETEST" in text_all or "RINGKASAN EKSEKUTIF" in text_all
    assert "10.0.5.2" in text_all  # missing in retest host listed


def test_static_seed_users_idempotent_and_rbac(tmp_path):
    from fastapi.testclient import TestClient
    from nessus_report.config import Settings
    from nessus_report.web.app import create_app

    s = Settings(
        secret_key="s" * 40,
        data_dir=tmp_path / "seed_data",
        default_admin_user="seed_admin",
        default_admin_password="SeedAdminPass#2026",
        default_operator_user="seed_op",
        default_operator_password="SeedOperatorPass#2026",
    )
    app1 = create_app(s, start_background=False)
    with TestClient(app1, follow_redirects=False) as c1, TestClient(app1, follow_redirects=False) as c2:
        # Both static accounts work straight on /login without /setup
        assert c1.get("/setup").status_code == 404
        assert login(c1, "seed_admin", "SeedAdminPass#2026").status_code == 303
        assert c1.get("/settings").status_code == 200
        assert login(c2, "seed_op", "SeedOperatorPass#2026").status_code == 303
        assert c2.get("/clients").status_code == 200
        assert c2.get("/settings").status_code == 403

        # Change seed_op password, restart app -> static seed must NOT overwrite it
        cp = c2.post("/account/password", data={
            "current_password": "SeedOperatorPass#2026",
            "new_password": "CustomRotatedPass#99",
            "confirm_password": "CustomRotatedPass#99",
            "csrf_token": csrf(c2, "/account/password"),
        })
        assert cp.status_code == 303

    app2 = create_app(s, start_background=False)
    with TestClient(app2, follow_redirects=False) as c3:
        assert login(c3, "seed_op", "SeedOperatorPass#2026").status_code == 400
        assert login(c3, "seed_op", "CustomRotatedPass#99").status_code == 303


