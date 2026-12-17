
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
