import pytest

from nessus_report.engine.render.pdf import PdfRenderer, footer_template


async def test_render_writes_pdf_atomically(tmp_path):
    out = tmp_path / "x.pdf"
    async with PdfRenderer() as r:
        n = await r.render("<html><body><h1>Hello</h1></body></html>", out)
        n2 = await r.render("<html><body><h1>Again</h1></body></html>", tmp_path / "y.pdf")
    data = out.read_bytes()
    assert data.startswith(b"%PDF") and n == len(data) and n2 > 0
    assert not list(tmp_path.glob("*.tmp"))


def test_footer_template_uses_client_text_escaped():
    assert "Confidential — intended recipient only" in footer_template("Confidential")
    html = footer_template("Confidential", "Acme <Corp> only")
    assert "Acme &lt;Corp&gt; only" in html and "intended recipient" not in html


async def test_renderer_passes_footer(tmp_path, monkeypatch):
    seen = []
    import nessus_report.engine.render.pdf as pdf_mod
    real = pdf_mod.footer_template
    monkeypatch.setattr(pdf_mod, "footer_template", lambda c, f=None: seen.append((c, f)) or real(c, f))
    async with PdfRenderer() as r:
        await r.render("<html><body><h1>x</h1></body></html>", tmp_path / "f.pdf", "Secret", "Custom footer")
    assert seen == [("Secret", "Custom footer")]


async def test_bookmarks_resolve_chromium_named_destinations(tmp_path):
    """Chromium stores anchors as PDF names ("/summary"); every bookmark must still land."""
    from pypdf import PdfReader

    body = (
        '<html><body><p><a href="#summary">s</a> <a href="#apx">a</a></p>'
        '<section id="summary" style="break-before:page"><h1>Summary</h1></section>'
        '<section id="apx" style="break-before:page"><h1>Appendix</h1></section>'
        "</body></html>"
    )
    out = tmp_path / "b.pdf"
    async with PdfRenderer() as r:
        await r.render(body, out, cover_html="<html><body><h1>Cover</h1></body></html>",
                       outlines=[("Cover", 0), ("TOC", 1), ("Summary", "#summary"),
                                 ("Appendix", "#apx"), ("Missing", "#nope")])
    reader = PdfReader(str(out))
    got = {o.title: reader.get_destination_page_number(o) for o in reader.outline}
    assert got == {"Cover": 0, "TOC": 1, "Summary": 2, "Appendix": 3}


_PNG = ("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/"
        "iZk9HQAAAABJRU5ErkJggg==")

_LONG_NAME = "PT. Perusahaan Teknologi Informasi dan Telekomunikasi Nusantara Raya Tbk Cabang Utama"
_LONG_TITLE = ("Laporan Penilaian Kerentanan Infrastruktur Jaringan dan Aplikasi Kritikal "
               "Seluruh Cabang Perusahaan Tahun Anggaran Berjalan")


def _stress_ctx(write_nessus, cover, image, **over):
    from test_render_html import make_ctx

    kw = dict(
        cover=cover, cover_image=image, consultant_logo=_PNG, client_logo=_PNG,
        client_name=_LONG_NAME, server_name="srv-" + "very-long-server-name-" * 3,
        report_title=_LONG_TITLE,
        footer_text="Dokumen ini bersifat rahasia dan hanya untuk penerima yang dituju. " * 3,
        doc_number="VA/2026/NOV/INFRA-CORE/000123", assessor="Analyst with a Rather Long Name")
    kw.update(over)
    return make_ctx(write_nessus, **kw)


_GEOMETRY_JS = """() => {
  const cover = document.querySelector('.cover');
  const c = cover.getBoundingClientRect();
  const out = {outside: [], scrollOverflow: cover.scrollHeight - cover.clientHeight,
               scrollOverflowX: cover.scrollWidth - cover.clientWidth,
               coverW: c.width, coverH: c.height, mainBottom: null, footTop: null};
  // No elements are skipped: the full-bleed decorations (.h-col, .i-frame, .i-img, .i-shade,
  // .f-band, ...) are expected to lie inside the cover rect too.
  for (const el of cover.querySelectorAll('*')) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    if (getComputedStyle(el).visibility === 'hidden') continue;
    if (r.left < c.left - 1 || r.top < c.top - 1 || r.right > c.right + 1 || r.bottom > c.bottom + 1)
      out.outside.push(el.className || el.tagName);
  }
  const main = cover.querySelector('.h-main, .i-main');
  const foot = cover.querySelector('.cv-foot');
  if (main && foot) {
    out.mainBottom = main.getBoundingClientRect().bottom;
    out.footTop = foot.getBoundingClientRect().top;
  }
  return out;
}"""


async def _cover_geometry(html):
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch()
        try:
            page = await browser.new_page(viewport={"width": 794, "height": 1123})
            await page.set_content(html)
            return await page.evaluate(_GEOMETRY_JS)
        finally:
            await browser.close()


@pytest.mark.parametrize("cover,image", [("A", None), ("G", None), ("H", None), ("I", None), ("I", _PNG)])
async def test_international_covers_fit_one_a4_page_under_stress(write_nessus, tmp_path, cover, image):
    """Long title, client, server name and footer plus logos must not push H or I past one page."""
    from pypdf import PdfReader

    from nessus_report.engine.render.html import render_cover_preview_html

    html = render_cover_preview_html(_stress_ctx(write_nessus, cover, image))
    out = tmp_path / f"{cover}.pdf"
    async with PdfRenderer() as r:
        await r.render("<html><body><p>Body</p></body></html>", out, cover_html=html)
    pages = PdfReader(str(out)).pages
    assert len(pages) == 2  # one cover page + the one-page stub body
    assert "Body" not in pages[0].extract_text() and "Body" in pages[1].extract_text()

    # .cover is overflow:hidden, so a page count alone cannot see clipping: check the geometry.
    g = await _cover_geometry(html)
    assert g["outside"] == [], g
    assert g["scrollOverflow"] <= 1 and g["scrollOverflowX"] <= 1, g
    if cover in ("H", "I"):
        assert g["mainBottom"] <= g["footTop"], g


@pytest.mark.parametrize("cover", ["H", "I"])
async def test_cover_geometry_check_catches_overflow(write_nessus, cover):
    """Guard for the check above: a huge title must be reported as overflow."""
    from nessus_report.engine.render.html import render_cover_preview_html

    huge = "Vulnerability Assessment " * 40
    html = render_cover_preview_html(_stress_ctx(write_nessus, cover, None, report_title=huge))
    g = await _cover_geometry(html)
    assert g["outside"] or g["scrollOverflow"] > 1 or g["mainBottom"] > g["footTop"], g
