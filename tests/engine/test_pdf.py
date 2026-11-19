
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
