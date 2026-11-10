from __future__ import annotations

from html import escape
from pathlib import Path

from playwright.async_api import Browser, Playwright, async_playwright

DEFAULT_CLASSIFICATION = "Confidential"


def footer_template(classification: str) -> str:
    return (
        '<div style="width:100%;font-size:7.5px;font-family:Arial,sans-serif;color:#667085;'
        'padding:0 16mm;display:flex;justify-content:space-between;">'
        f'<span>{escape(classification)}</span>'
        '<span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>'
        '</div>'
    )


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

    async def render(self, html: str, out: Path, classification: str = DEFAULT_CLASSIFICATION) -> int:
        assert self._browser is not None, "use PdfRenderer as an async context manager"
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".tmp")
        page = await self._browser.new_page()
        try:
            await page.set_content(html, wait_until="load")
            data = await page.pdf(
                format="A4", print_background=True, prefer_css_page_size=True,
                display_header_footer=True, header_template="<span></span>",
                footer_template=footer_template(classification),
            )
            tmp.write_bytes(data)
            tmp.replace(out)
            return len(data)
        finally:
            tmp.unlink(missing_ok=True)
            await page.close()
