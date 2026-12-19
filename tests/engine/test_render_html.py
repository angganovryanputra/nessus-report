import re
from datetime import date

import pytest

from nessus_report.engine.analytics import build_summary
from nessus_report.engine.parser import iter_hosts
from nessus_report.engine.remediation import os_family
from nessus_report.engine.render.context import ReportContext, build_filename
from nessus_report.engine.render.covers import COVER_CODES
from nessus_report.engine.render.html import render_report_html

HEADINGS = [
    "Exploitability Indicators", "Vulnerability Age", "CVSS v3 Score Distribution",
    "Top Remediation Priorities", "Remediation by Package", "Detected Services",
    "Exploit Code Maturity", "Findings Overview", "Finding Details", "Appendix A", "Appendix B",
]

LONG_OUTPUT = "\n".join(f"line {i}" for i in range(1, 5001))

PROPS = {
    "host-ip": "10.1.1.5",
    "host-fqdn": "db01.example.test",
    "operating-system": "Oracle Linux 8.4",
    "Credentialed_Scan": "true",
    "HOST_START": "Mon Nov  9 13:56:00 2026",
    "HOST_END": "Mon Nov  9 14:15:00 2026",
}


def _pkg(pid, name, sev, **kw):
    base = {"plugin_id": pid, "plugin_name": name, "family": "Oracle Linux Local Security Checks",
            "severity": sev}
    base.update(kw)
    return base


ITEMS = [
    _pkg(157122, "Oracle Linux 8 : polkit (ELSA-2022-0267)", 3,
         vpr_score="9.7", epss_score="0.9492", cvss3_base_score="7.8",
         **{"cisa-known-exploited": "2022/07/18"}, exploit_available="true",
         exploit_code_maturity="High", exploit_framework_metasploit="true",
         age_of_vuln="730 days +", patch_publication_date="2022/01/25",
         cve=["CVE-2021-4034"], solution="Update the affected polkit packages.",
         see_also="https://linux.oracle.com/errata/ELSA-2022-0267.html",
         plugin_output=("\n  Remote package installed : polkit-0.115-11.0.1.el8\n"
                        "  Should be                : polkit-0.115-13.0.1.el8_5.1\n\n"
                        "  Remote package installed : polkit-libs-0.115-11.0.1.el8\n"
                        "  Should be                : polkit-libs-0.115-13.0.1.el8_5.1\n")),
    _pkg(200001, "Oracle Linux 8 : Unbreakable Enterprise kernel (ELSA-2024-12271)", 4,
         vpr_score="9.6", cvss3_base_score="9.8", patch_publication_date="2024/05/01",
         age_of_vuln="365 - 730 days", cve=["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003",
                                            "CVE-2024-0004"],
         solution="Update the affected kernel-uek packages.",
         plugin_output=("Remote package installed : kernel-uek-5.4.17-2102.201.3.el8uek\n"
                        "Should be                : kernel-uek-5.4.17-2136.361.4.el8uek\n")),
    _pkg(200002, "Oracle Linux 8 : Unbreakable Enterprise kernel (ELSA-2022-9709)", 3,
         vpr_score="9.6", cvss3_base_score="7.8", patch_publication_date="2022/08/01",
         cve=["CVE-2022-0001"], solution="Update kernel-uek.",
         plugin_output=("Remote package installed : kernel-uek-5.4.17-2102.201.3.el8uek\n"
                        "Should be                : kernel-uek-5.4.17-2136.300.1.el8uek\n")),
    _pkg(51192, "SSL Certificate Cannot Be Trusted", 3, family="General", port=443,
         svc_name="www", vpr_score="5.0", cvss3_base_score="6.5",
         solution="Purchase or generate a proper SSL certificate.",
         plugin_output=LONG_OUTPUT),
    _pkg(300001, "Oracle Linux 8 : libzzmedium (ELSA-2023-1111)", 2,
         cvss3_base_score="5.5", solution="Update libzzmedium."),
    {"plugin_id": 22964, "plugin_name": "Service Detection", "family": "Service detection",
     "severity": 0, "port": 22, "svc_name": "ssh"},
    {"plugin_id": 22964, "plugin_name": "Service Detection", "family": "Service detection",
     "severity": 0, "port": 443, "svc_name": "www"},
]


def make_ctx(write_nessus, **over):
    path = write_nessus([{"name": "10.1.1.5", "props": PROPS, "items": ITEMS}])
    host = next(iter_hosts(path))
    kw = dict(
        consultant_name="PT. PGAS Telekomunikasi Nusantara (PGNCOM)", consultant_logo=None,
        client_name="Example Client Tbk", client_logo=None, brand_color="#0B6E79",
        cover_image=None, cover="A", doc_number="DOC-001", report_date=date(2026, 11, 10),
        assessor="Analyst", classification="Confidential", server_name="Database Prod",
        host=host, summary=build_summary(host), os_family=os_family(host.os),
    )
    kw.update(over)
    return ReportContext(**kw)


def _section(html: str, sid: str) -> str:
    start = html.index(f'id="{sid}"')
    nxt = html.find('<section class="major', start + 1)
    return html[start: nxt if nxt != -1 else len(html)]


def test_no_external_urls(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    assert not re.search(r"""src\s*=\s*["']?\s*https?://""", html, re.I)
    assert not re.search(r"""url\(\s*["']?\s*https?://""", html, re.I)
    assert "@import" not in html
    assert "@font-face" in html and "base64," in html


def test_headings_present(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    for h in HEADINGS:
        assert h in html, h
    assert "Comparison with Initial Assessment" not in html
    assert "Vulnerability Assessment Report" in html
    assert "(Retest)" not in html


@pytest.mark.parametrize("cover", list(COVER_CODES))
def test_cover_variants(write_nessus, cover):
    html = render_report_html(make_ctx(write_nessus, cover=cover, brand_color="#AB12CD"))
    if cover == "A":
        assert re.search(r'class="[^"]*\bcover-ip\b[^"]*"[^>]*>\s*10\.1\.1\.5\s*<', html)
    if cover == "B":
        assert "#AB12CD" in html
        assert 'class="cover cover-b ' in html
    if cover in ("H", "I"):
        assert f'class="cover cover-{cover.lower()} ' in html
        assert "--brand:#AB12CD" in html
        assert html.index('class="logo consultant"') < html.index('class="logo client"')
    if cover == "H":
        assert "cv-issuer" in html and "cv-recipient" in html
    if cover == "I":
        assert "cv-dark" in html
    if cover == "C":
        assert 'class="c-pattern"' in html
        assert not re.search(r"""<img[^>]*src=["']?["'\s>]""", html)


def test_cover_c_with_image(write_nessus):
    img = "data:image/png;base64,iVBORw0KGgo="
    html = render_report_html(make_ctx(write_nessus, cover="C", cover_image=img))
    assert f'src="{img}"' in html
    assert 'class="c-pattern"' not in html


def test_unsafe_brand_color_and_logo_rejected(write_nessus):
    html = render_report_html(make_ctx(
        write_nessus, cover="B", brand_color="red;background:url(https://x.test/a)",
        client_logo="https://x.test/logo.png"))
    assert "x.test" not in html


def test_escapes_user_text(write_nessus):
    html = render_report_html(make_ctx(write_nessus, client_name="<script>x</script>"))
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;x&lt;/script&gt;" in html


def test_plugin_output_truncated(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    details = _section(html, "finding-details")
    assert "line 60</pre>" in details
    assert "line 61" not in details and "line 5000" not in details
    assert "(output truncated — 4,940 more lines)" in details


def test_medium_not_in_details(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    assert "libzzmedium" not in _section(html, "finding-details")
    assert "libzzmedium" in _section(html, "appendix-a")


def test_detail_block_content(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    d = _section(html, "finding-details")
    # single-advisory package block
    assert "ELSA-2022-0267" in d and "CVE-2021-4034" in d and "Nessus plugin 157122" in d
    assert "polkit-0.115-13.0.1.el8_5.1" in d and "polkit-libs-0.115-11.0.1.el8" in d
    assert "Patch available since 25 Jan 2022 (1,749 days)." in d
    assert "sudo dnf update polkit polkit-libs" in d
    assert "linux.oracle.com/errata/ELSA-2022-0267.html" in d
    assert "94.9%" in d and "18 Jul 2022" in d
    # multi-advisory kernel group: group-level metrics, one command with reboot
    assert "Unbreakable Enterprise kernel — 2 security advisories" in d
    assert "sudo dnf update kernel-uek &amp;&amp; sudo reboot" in d
    assert "kernel-uek-5.4.17-2136.361.4.el8uek" in d  # latest advisory's target


def test_cves_capped_at_three(write_nessus):
    from nessus_report.engine.grouping import FindingGroup
    from nessus_report.engine.render.views import id_line
    ctx = make_ctx(write_nessus)
    one = next(f for f in ctx.host.findings if f.plugin_id == 200001)
    single = FindingGroup("pkg:x", "x", True, [one])
    assert id_line(single) == ("ELSA-2024-12271 · CVE-2024-0001, CVE-2024-0002, CVE-2024-0003 +1"
                               " · Nessus plugin 200001")


def test_truncate_caps_long_lines():
    from nessus_report.engine.render.views import truncate_lines
    text, more = truncate_lines("x" * 5_000_000)
    assert more == 0 and len(text) < 500 and text.endswith(" …")


def test_out_of_scope_note(write_nessus):
    html = render_report_html(make_ctx(write_nessus, out_of_initial_scope=True))
    assert "This host was not part of the initial assessment scope." in html


def test_filename():
    assert build_filename("10.1.1.5", "DB/Prod: main*", False) == "10.1.1.5_DB-Prod-main.pdf"
    assert build_filename("10.1.1.5", None, True) == "10.1.1.5_Retest.pdf"
    assert build_filename("10.1.1.5", "../../etc", False) == "10.1.1.5_etc.pdf"
    assert build_filename("10.1.1.5", "DB Prod", True) == "10.1.1.5_DB-Prod_Retest.pdf"
    assert build_filename("10.1.1.5", "///", False) == "10.1.1.5.pdf"


def test_golden_render(golden_host, golden):
    host = golden_host
    ctx = ReportContext(
        consultant_name="PT. PGAS Telekomunikasi Nusantara (PGNCOM)", consultant_logo=None,
        client_name="Client", client_logo=None, brand_color="#0B6E79", cover_image=None,
        cover="A", doc_number=None, report_date=date(2026, 11, 10), assessor=None,
        classification="Confidential", server_name=None, host=host,
        summary=build_summary(host), os_family=os_family(host.os))
    html = render_report_html(ctx)
    for h in HEADINGS:
        assert h in html
    for needle in golden["html_needles"]:
        assert needle in html
    assert not re.search(r"""(src\s*=|url\()\s*["']?\s*https?://""", html, re.I)


# ---------------------------------------------------------------- retest

def make_retest_ctx(write_nessus, **over):
    """Initial = the ITEMS host; retest drops polkit and kernel ELSA-2022-9709, adds two new."""
    from dataclasses import replace

    from nessus_report.engine.models import Finding
    from nessus_report.engine.retest import compare

    initial = make_ctx(write_nessus).host
    kept = [f for f in initial.findings if f.plugin_id not in (157122, 200002)]
    new_after = Finding(plugin_id=400001, plugin_name="Oracle Linux 8 : openssl (ELSA-2026-5555)",
                        family="Oracle Linux Local Security Checks", severity=4, port=0,
                        protocol="tcp", svc_name="general", vpr=9.0,
                        vuln_pub_date=date(2026, 8, 1), solution="Update openssl.")
    new_older = Finding(plugin_id=400002, plugin_name="Apache HTTP Server Old Issue",
                        family="Web Servers", severity=3, port=80, protocol="tcp",
                        svc_name="www", vpr=7.0, vuln_pub_date=date(2019, 1, 1))
    retest_host = replace(initial, findings=kept + [new_after, new_older])
    result = compare(initial, retest_host, date(2026, 5, 4))
    kw = dict(host=retest_host, summary=build_summary(retest_host), retest=result)
    kw.update(over)
    return make_ctx(write_nessus, **kw)


@pytest.mark.parametrize("cover", list(COVER_CODES))
def test_retest_title_on_cover_and_header(write_nessus, cover):
    html = render_report_html(make_retest_ctx(write_nessus, cover=cover))
    assert html.count("Vulnerability Assessment Report (Retest)") >= 3  # <title>, cover, header
    cover_html = html[html.index('class="cover '):html.index('<section class="major')]
    assert "Vulnerability Assessment Report (Retest)" in cover_html


def test_retest_comparison_page(write_nessus):
    html = render_report_html(make_retest_ctx(write_nessus))
    comp = _section(html, "retest-comparison")
    assert "Comparison with Initial Assessment" in comp
    assert "40% of initial findings have been remediated." in comp  # 2 of 5
    for label in ("Fixed", "Partially Fixed", "Still Open", "New"):
        assert label in comp
    # Comparison page comes before the summary of the retest scan.
    assert html.index('id="retest-comparison"') < html.index('id="summary"')


def test_retest_status_table(write_nessus):
    html = render_report_html(make_retest_ctx(write_nessus))
    st = _section(html, "retest-status")
    assert "Partially Fixed (1/2)" in st
    assert "Still Open" in st and "Fixed" in st
    assert "polkit" in st and "libzzmedium" in st  # all initial groups, Medium included
    assert "New – published after initial scan" in st
    assert "New – not previously detected" in st


def test_retest_details_only_open_partial_and_new(write_nessus):
    html = render_report_html(make_retest_ctx(write_nessus))
    d = _section(html, "finding-details")
    assert "polkit" not in d  # fixed group: one line in the status table, no detail block
    assert "ELSA-2022-9709" not in d  # fixed advisory of the partial group
    assert "Unbreakable Enterprise kernel" in d and "Partially Fixed (1/2)" in d
    assert "SSL Certificate Cannot Be Trusted" in d and "Still Open" in d
    assert "openssl" in d and "New – published after initial scan" in d
    assert "Apache HTTP Server Old Issue" in d and "New – not previously detected" in d
    assert "libzzmedium" not in d


def test_retest_zero_initial_findings_note(write_nessus):
    from dataclasses import replace

    from nessus_report.engine.retest import compare
    ctx = make_retest_ctx(write_nessus)
    empty = replace(ctx.host, findings=[])
    ctx.retest = compare(empty, ctx.host, date(2026, 5, 4))
    comp = _section(render_report_html(ctx), "retest-comparison")
    assert "No findings were recorded in the initial assessment; there is nothing to compare." in comp


def test_retest_view_skips_unused_initial_details(write_nessus):
    from nessus_report.engine.render.views import build_view

    assert build_view(make_ctx(write_nessus)).details  # initial report: detail blocks built
    assert build_view(make_retest_ctx(write_nessus)).details == []  # retest uses r.details


def test_view_uses_client_title_and_footer(write_nessus):
    from nessus_report.engine.render.views import build_view
    ctx = make_ctx(write_nessus, report_title="Penetration Test", footer_text="Custom footer")
    v = build_view(ctx)
    assert v.title == "Penetration Test" and v.footer == "Custom footer"
    html = render_report_html(ctx)
    assert "Custom footer" in html


def test_view_defaults_unchanged(write_nessus):
    from nessus_report.engine.render.views import build_view
    v = build_view(make_ctx(write_nessus))
    assert v.title == "Vulnerability Assessment Report"
    assert v.footer == "Confidential — intended recipient only"


def test_cover_preview_html_contains_only_cover(write_nessus):
    from nessus_report.engine.render.html import render_cover_preview_html
    ctx = make_ctx(write_nessus, cover="B")
    html = render_cover_preview_html(ctx)
    assert "cover-b" in html
    assert "10.1.1.5" in html
    assert 'id="summary"' not in html
    assert "major" not in html.split("</style>")[-1]


@pytest.mark.parametrize("cover", list(COVER_CODES))
def test_every_cover_shows_the_document_essentials(write_nessus, cover):
    html = render_report_html(make_ctx(write_nessus, cover=cover, brand_color="#F2C230"))
    page = html[html.index('class="cover '):html.index('<section class="major')]
    assert f"cover-{cover.lower()}" in page
    for needed in ("10.1.1.5", "Vulnerability Assessment Report", "cv-class", "cover-docmeta",
                   'class="logo client"', 'class="logo consultant"', "cv-counts"):
        assert needed in page, (cover, needed)
    assert "#00ACF0" not in page  # no colours hard-coded for one company


def test_brand_shades_keep_text_readable():
    from nessus_report.engine.render.views import _luminance, brand_deep, brand_on

    for colour in ("#0B6E79", "#F2C230", "#FFFFFF", "#000000", "#C0262D"):
        deep = brand_deep(colour)
        assert (1.05) / (_luminance(deep) + 0.05) >= 7, colour  # white text on the dark shade
        on = brand_on(colour)
        lum_on = 1.0 if on == "#FFFFFF" else _luminance(on)
        hi, lo = sorted((lum_on, _luminance(colour)), reverse=True)
        assert (hi + 0.05) / (lo + 0.05) >= 3, colour  # large text on a solid brand fill
