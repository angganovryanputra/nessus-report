"""Page flow for short sections and the OS label in the portfolio host matrix."""
import re

from test_render_html import make_ctx  # noqa: E402 - sibling test module (rootdir-less import)

from nessus_report.engine.render.html import render_report_html
from nessus_report.engine.rollup import short_os_name


def _classes(html: str, section_id: str) -> str:
    m = re.search(rf'<section class="([^"]+)" id="{section_id}"', html)
    assert m, section_id
    return m.group(1)


def test_short_sections_flow_instead_of_opening_a_page(write_nessus):
    html = render_report_html(make_ctx(write_nessus))
    # The fixture host has a handful of findings and ports: appendix B and C are short.
    assert "flow" in _classes(html, "appendix-b")
    assert "flow" in _classes(html, "appendix-c")
    # Appendix A and the methodology always start on a fresh page.
    assert "flow" not in _classes(html, "appendix-a")
    assert "flow" not in _classes(html, "appendix-d")


def test_short_os_name_keeps_the_real_os():
    assert short_os_name("Oracle Linux 8.8") == "Oracle Linux 8.8"
    assert short_os_name("Microsoft Windows Server 2019 Standard") == "Windows Server 2019"
    assert short_os_name("Linux Kernel 5.x\nLinux Kernel 4.x") == "Linux Kernel 5.x"
    assert short_os_name(None) == ""
    assert len(short_os_name("x" * 80)) == 30
