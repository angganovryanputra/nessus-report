from pathlib import Path

from nessus_report.engine.render.pdf import PdfRenderer


async def test_render_writes_pdf_atomically(tmp_path):
    out = tmp_path / "x.pdf"
    async with PdfRenderer() as r:
        n = await r.render("<html><body><h1>Hello</h1></body></html>", out)
        n2 = await r.render("<html><body><h1>Again</h1></body></html>", tmp_path / "y.pdf")
    data = out.read_bytes()
    assert data.startswith(b"%PDF") and n == len(data) and n2 > 0
    assert not list(tmp_path.glob("*.tmp"))
