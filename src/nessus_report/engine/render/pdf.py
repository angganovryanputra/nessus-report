from __future__ import annotations

import asyncio
import io
from html import escape
from pathlib import Path

from pypdf import PdfReader, PdfWriter
from playwright.async_api import Browser, Playwright, async_playwright

DEFAULT_CLASSIFICATION = "Confidential"


def footer_template(classification: str, footer: str | None = None) -> str:
    text = footer or f"{classification} — intended recipient only"
    return (
        '<div style="width:100%;font-size:7.5px;font-family:Arial,sans-serif;color:#667085;'
        'padding:0 16mm;display:flex;justify-content:space-between;">'
        f'<span>{escape(text)}</span>'
        '<span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>'
        '</div>'
    )


def _merge(parts: tuple[bytes, ...], tmp: Path, out: Path) -> int:
    """Concatenate PDF ``parts`` into ``out`` (written via ``tmp``); returns its size."""
    w = PdfWriter()
    for data in parts:
        for pg in PdfReader(io.BytesIO(data)).pages:
            w.add_page(pg)
    with tmp.open("wb") as fh:
        w.write(fh)
    tmp.replace(out)
    return out.stat().st_size


class PdfRenderer:
    """One headless Chromium per renderer; one fresh page per PDF."""

    def __init__(self) -> None:
        self._pw: Playwright | None = None
        self._browser: Browser | None = None

    async def __aenter__(self) -> PdfRenderer:
        self._pw = await async_playwright().start()
        try:
            self._browser = await self._pw.chromium.launch()
        except BaseException:
            await self._pw.stop()
            raise
        return self

    async def __aexit__(self, *exc) -> None:
        try:
            if self._browser:
                await self._browser.close()
        finally:
            if self._pw:
                await self._pw.stop()

    async def render(self, html: str, out: Path, classification: str = DEFAULT_CLASSIFICATION,
                     footer: str | None = None) -> int:
        assert self._browser is not None, "use PdfRenderer as an async context manager"
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".tmp")
        try:
            cover = await self._pdf(html, ".cover", classification, cover=True, footer=footer)
            body = await self._pdf(html, ".cover", classification, cover=False, footer=footer)
            # pypdf is CPU-bound: merge off the event loop so other workers keep running.
            return await asyncio.to_thread(_merge, (cover, body), tmp, out)
        finally:
            tmp.unlink(missing_ok=True)

    async def _pdf(self, html: str, sel: str, classification: str, cover: bool,
                   footer: str | None = None) -> bytes:
        """Render only the cover (no header/footer) or only the body (numbered footer)."""
        hide = f"body > :not({sel}){{display:none !important}}" if cover else f"{sel}{{display:none !important}}"
        page = await self._browser.new_page()
        try:
            await page.set_content(html, wait_until="load")
            await page.add_style_tag(content=hide)
            if cover:
                return await page.pdf(format="A4", print_background=True, prefer_css_page_size=True)
            return await page.pdf(
                format="A4", print_background=True, prefer_css_page_size=True,
                display_header_footer=True, header_template="<span></span>",
                footer_template=footer_template(classification, footer))
        finally:
            await page.close()
