"""Branding in the report body and running header, Indonesian classification, host labels."""
import base64

from test_render_html import make_ctx  # noqa: E402 - sibling test module (rootdir-less import)

from nessus_report.engine.render.context import host_header, localize_classification
from nessus_report.engine.render.html import render_report_html
from nessus_report.engine.render.pdf import header_template

PNG_URI = "data:image/png;base64," + base64.b64encode(
    base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgWPMBAAJMAZ2BYTVEAAAAAElFTkSuQmCC")
).decode()


def test_header_template_places_both_logos():
    html = header_template("10.0.0.1 · web", "Report · Rahasia", PNG_URI, PNG_URI)
    assert html.count("<img ") == 2
    assert html.index("10.0.0.1") > html.index("<img ")        # consultant logo before the host
    assert html.rindex("<img ") > html.index("Report · Rahasia")  # client logo after the title


def test_header_template_ignores_non_data_uri_logos():
    html = header_template("a", "b", "https://evil.example/x.png", "javascript:alert(1)")
    assert "<img" not in html


def test_logos_appear_in_masthead_and_signoff(write_nessus):
    html = render_report_html(make_ctx(write_nessus, client_logo=PNG_URI, consultant_logo=PNG_URI))
    assert 'class="mh-logo"' in html and 'class="signoff-logo"' in html
    # cover (2) + masthead (2) + sign-off (3)
    assert html.count(PNG_URI) >= 7


def test_report_without_logos_falls_back_to_names(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    assert 'class="mh-logo"' not in html and 'class="signoff-logo"' not in html
    assert "Example Client Tbk" in html


def test_indonesian_report_localizes_standard_classification(write_nessus):
    ctx = make_ctx(write_nessus, language="id")
    assert ctx.classification == "Rahasia"
    html = render_report_html(ctx)
    assert "Rahasia" in html and ">Confidential<" not in html


def test_custom_classification_is_kept():
    assert localize_classification("TLP:AMBER", "id") == "TLP:AMBER"
    assert localize_classification("Confidential", "en") == "Confidential"
    assert localize_classification("internal use only", "id") == "Hanya untuk Penggunaan Internal"


def test_host_without_name_has_no_placeholder(write_nessus):
    ctx = make_ctx(write_nessus, server_name=None)
    ctx.host.fqdn = None
    html = render_report_html(ctx)
    assert "10.1.1.5 · —" not in html
    assert host_header(None, ctx.host) == "10.1.1.5"


def test_fqdn_used_when_no_server_name(write_nessus):
    ctx = make_ctx(write_nessus, server_name=None)
    assert host_header(None, ctx.host) == "10.1.1.5 · db01.example.test"
    html = render_report_html(ctx)
    assert html.count("db01.example.test") >= 1


def test_most_severe_package_is_named_first_on_ties(write_nessus):
    from nessus_report.engine.analytics import build_summary

    ctx = make_ctx(write_nessus)
    s = build_summary(ctx.host)
    counts = [len(g.findings) for g in s.top_packages]
    assert counts == sorted(counts, reverse=True)
    for a, b in zip(s.top_packages, s.top_packages[1:], strict=False):
        if len(a.findings) == len(b.findings):
            assert a.max_severity >= b.max_severity
