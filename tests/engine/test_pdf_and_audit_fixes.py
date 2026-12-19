from __future__ import annotations

import math
from datetime import date, datetime
from pathlib import Path

from pypdf import PdfReader, PdfWriter

from nessus_report.engine.analytics import build_summary
from nessus_report.engine.models import Finding, HostData, ServiceItem
from nessus_report.engine.parser import iter_hosts
from nessus_report.engine.remediation import os_family, remediation_command
from nessus_report.engine.render.context import ReportContext, build_filename
from nessus_report.engine.render.html import render_report_html, render_rollup_html
from nessus_report.engine.render.i18n import tr
from nessus_report.engine.render.pdf import (
    PdfRenderer,
    _merge,
    footer_template,
    host_outlines,
    rollup_outlines,
)
from nessus_report.engine.render.views_rollup import RollupContext
from nessus_report.engine.retest import compare
from nessus_report.engine.rollup import build_rollup
from nessus_report.engine.versions import is_kernel_package, pkg_name


def _sample_finding(**over) -> Finding:
    kw = dict(
        plugin_id=1001,
        plugin_name="Ubuntu 22.04 LTS : openssl (USN-6000-1)",
        family="Ubuntu Local Security Checks",
        severity=4,
        port=443,
        protocol="tcp",
        svc_name="www",
        cves=["CVE-2024-0001"],
        cvss3_base=9.8,
        vpr=9.4,
        kev_date=date(2024, 1, 10),
        exploit_maturity="Proof of Concept",
        patch_pub_date=date(2024, 1, 5),
        description="Remote TLS flaw.",
        solution="Upgrade openssl.",
        plugin_output=(
            "Remote package installed : openssl_3.0.2-0ubuntu1.10\n"
            "Should be : openssl_3.0.2-0ubuntu1.15"
        ),
    )
    kw.update(over)
    return Finding(**kw)


def _sample_host(findings: list[Finding] | None = None, **over) -> HostData:
    kw = dict(
        name="10.0.0.10",
        ip="2001:db8:85a3::8a2e:370:7334",
        fqdn="app.internal",
        os="Ubuntu 22.04 LTS",
        scan_start=datetime(2026, 6, 1, 10, 0),
        findings=[_sample_finding()] if findings is None else findings,
        services=[ServiceItem(port=443, protocol="tcp", svc_name="www")],
    )
    kw.update(over)
    return HostData(**kw)


def test_debian_and_kernel_package_parsing_and_shlex_remediation():
    assert pkg_name("openssl_3.0.2-0ubuntu1.10") == "openssl"
    assert pkg_name("linux-image-5.15.0-91-generic_5.15.0-91.101") == "linux-image-5.15.0-91-generic"
    assert is_kernel_package("linux-image-5.15.0-91-generic")
    assert os_family("Ubuntu 22.04 LTS") == "debian"
    cmd = remediation_command("debian", ["openssl; rm -rf /", "curl"], kernel=True)
    assert cmd is not None
    assert "'openssl; rm -rf /'" in cmd
    assert cmd.endswith("&& sudo reboot")


def test_nan_cvss_and_negative_patch_age_are_sanitized(tmp_path):
    nessus_xml = b"""<?xml version="1.0" ?>
    <NessusClientData_v2>
      <Report name="Test">
        <ReportHost name="10.0.0.1">
          <HostProperties>
            <tag name="host-ip">10.0.0.1</tag>
            <tag name="HOST_START">Mon Jun  1 10:00:00 2026</tag>
          </HostProperties>
          <ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="123" pluginName="Test Plugin" pluginFamily="General">
            <cvss3_base_score>NaN</cvss3_base_score>
            <vpr_score>inf</vpr_score>
            <exploitability_ease>No</exploitability_ease>
          </ReportItem>
        </ReportHost>
      </Report>
    </NessusClientData_v2>"""
    p = tmp_path / "nan.nessus"
    p.write_bytes(nessus_xml)
    hosts = list(iter_hosts(p))
    assert len(hosts) == 1
    f = hosts[0].findings[0]
    assert f.cvss3_base is None
    assert f.vpr is None

    future_patch = _sample_finding(
        patch_pub_date=date(2030, 1, 1),
        cvss3_base=99.0,
        exploit_maturity="Proof of Concept",
    )
    summary = build_summary(_sample_host([future_patch]), reference_date=date(2026, 6, 1))
    assert summary.median_patch_age_days == 0
    assert 10 in summary.cvss_bins
    assert summary.maturity["PoC"] == 1


def test_build_filename_fallback_and_id_footer_template():
    assert build_filename("...", None, retest=False) == "host.pdf"
    assert build_filename("10.0.0.1", "web/01", retest=True) == "10.0.0.1_web-01_Retest.pdf"
    id_footer = footer_template("Rahasia", None, lang="id")
    assert "Halaman" in id_footer and "hanya untuk penerima yang berhak" in id_footer


def test_sla_breached_pill_document_signoff_compliance_and_retest_fixes():
    old_finding = _sample_finding(
        patch_pub_date=date(2024, 1, 1),
        vpr=9.5,
        kev_date=date(2024, 1, 2),
        plugin_output="openssl_1.0-1ubuntu1",
    )
    host = _sample_host([old_finding])
    ctx = ReportContext(
        consultant_name="PGNCOM",
        consultant_logo=None,
        client_name="Acme Corp",
        client_logo=None,
        brand_color="#0B6E79",
        cover_image=None,
        cover="A",
        doc_number="DOC-001",
        report_date=date(2026, 6, 1),
        assessor="Alice",
        requester="Rina",
        report_name="Q2 Audit",
        classification="Confidential",
        server_name="srv-prod-01",
        host=host,
        summary=build_summary(host, reference_date=date(2026, 6, 1)),
        os_family="debian",
        language="en",
    )
    html = render_report_html(ctx)
    assert "SLA BREACHED" in html
    assert "Document Control &amp; Sign-Off" in html or "Document Control" in html
    assert "Compliance &amp; Audit Framework Mapping" in html
    assert "PCI-DSS" in html and "ISO/IEC 27001" in html
    assert "Rina" in html
    assert "72h" in html  # Immediate 72h tier unified

    # Retest with empty initial scope + credential drop
    initial_empty = HostData(name="10.0.0.1", ip="10.0.0.1", credentialed=True, findings=[])
    retest_no_cred = HostData(
        name="10.0.0.1",
        ip="10.0.0.1",
        scan_start=datetime(2026, 7, 1, 12, 0),
        credentialed=False,
        findings=[old_finding],
    )
    comp = compare(initial_empty, retest_no_cred, None)
    retest_ctx = ReportContext(
        consultant_name="PGNCOM",
        consultant_logo=None,
        client_name="Acme Corp",
        client_logo=None,
        brand_color="#0B6E79",
        cover_image=None,
        cover="A",
        doc_number="DOC-002",
        report_date=date(2026, 7, 1),
        assessor="Alice",
        classification="Confidential",
        server_name="srv-prod-01",
        host=retest_no_cred,
        summary=build_summary(retest_no_cred, reference_date=date(2026, 7, 1)),
        os_family="debian",
        retest=comp,
        language="en",
    )
    retest_html = render_report_html(retest_ctx)
    assert "UNVERIFIED (CREDENTIAL DROP)" in retest_html
    assert 'href="#r-01"' in retest_html
    assert "No Baseline" in retest_html
    assert 'aria-label="N/A"' in retest_html

    # Rollup cover & out-of-scope badge + Appendix ID localization sanity
    rollup_sum = build_rollup(
        [(ctx.server_name, ctx.host, None), (retest_ctx.server_name, retest_ctx.host, None)],
        missing=[],
        is_retest=True,
    )
    rctx = RollupContext(
        consultant_name="PGNCOM",
        consultant_logo=None,
        client_name="Acme",
        client_logo=None,
        brand_color="#0B6E79",
        cover_image=None,
        cover="b",
        ticket_no="T-ROLL",
        doc_number="DOC-R",
        report_date=date(2026, 7, 1),
        report_title=None,
        footer_text=None,
        requester="Rina",
        assessor="Alice",
        classification="Confidential",
        language="id",
        summary=rollup_sum,
    )
    cover_h, body_h = render_rollup_html(rctx)
    assert "cover" in cover_h
    assert "Credentialed Scan" in body_h
    assert "Matriks Risiko Setiap Host" in body_h
    assert "Di Luar Cakupan" in body_h

    id_host_html = render_report_html(
        ReportContext(**{**ctx.__dict__, "host": _sample_host([old_finding], credentialed=True), "language": "id"})
    )
    assert tr("id", "apx_b_cap") in id_host_html
    for term in ("Critical", "Exploit Maturity", "Credentialed Scan", "SLA BREACHED", "Hardening Konfigurasi"):
        assert term in id_host_html

    id_retest_html = render_report_html(ReportContext(**{**retest_ctx.__dict__, "language": "id"}))
    assert "Tanpa Baseline" in id_retest_html
    assert "TIDAK TERVERIFIKASI (UNCREDENTIALED)" in id_retest_html


def test_pdf_merge_preserves_named_destinations_outlines_and_metadata(tmp_path):
    # Create two tiny PDFs: cover (1p) + body (1p with named destination "summary")
    cover_buf = Path(tmp_path / "cover.pdf")
    body_buf = Path(tmp_path / "body.pdf")
    w1 = PdfWriter()
    w1.add_blank_page(width=200, height=200)
    with cover_buf.open("wb") as fh:
        w1.write(fh)

    w2 = PdfWriter()
    w2.add_blank_page(width=200, height=200)
    w2.add_named_destination("summary", 0)
    w2.add_outline_item(title="OldBookmark", page_number=0)
    with body_buf.open("wb") as fh:
        w2.write(fh)

    out = tmp_path / "merged.pdf"
    tmp = tmp_path / "merged.tmp"
    size = _merge(
        (cover_buf.read_bytes(), body_buf.read_bytes()),
        tmp,
        out,
        outlines=[("Cover", 0), ("Summary", "#summary")],
        metadata={"/Title": "Test Report", "/Author": "Bob"},
    )
    assert size > 0 and out.is_file() and not tmp.exists()
    reader = PdfReader(str(out))
    assert len(reader.pages) == 2
    assert "summary" in reader.named_destinations
    assert reader.metadata is not None
    assert reader.metadata.get("/Title") == "Test Report"
    assert reader.metadata.get("/Author") == "Bob"
    titles = [item.title for item in reader.outline if hasattr(item, "title")]
    assert "Cover" in titles and "Summary" in titles
    assert "OldBookmark" not in titles
    assert any(t[1] == "#appendix-d" for t in host_outlines("en", False))
    assert any(t[1] == "#sec-retest" for t in rollup_outlines("id", True))


async def test_pdf_renderer_recycling_max_renders_1(tmp_path):
    out1 = tmp_path / "r1.pdf"
    out2 = tmp_path / "r2.pdf"
    async with PdfRenderer(max_concurrent=1, max_renders=1, idle_timeout=60.0) as renderer:
        s1 = await renderer.render("<html><body><div class='cover'>C1</div><h1>P1</h1></body></html>", out1)
        s2 = await renderer.render("<html><body><div class='cover'>C2</div><h1>P2</h1></body></html>", out2)
    assert s1 > 0 and s2 > 0
    assert out1.read_bytes().startswith(b"%PDF")
    assert out2.read_bytes().startswith(b"%PDF")
