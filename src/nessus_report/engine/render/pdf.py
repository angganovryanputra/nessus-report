from __future__ import annotations

import asyncio
import io
import logging
import time
import uuid
from html import escape
from pathlib import Path
from typing import Any

from pypdf import PdfReader, PdfWriter
from playwright.async_api import Browser, Playwright, Route, async_playwright

from .i18n import norm_lang, tr

log = logging.getLogger(__name__)

DEFAULT_CLASSIFICATION = "Confidential"
_CHROME_ARGS = [
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-extensions",
    "--disable-background-networking",
    "--no-first-run",
]
_ALLOWED_SCHEMES = ("data:", "about:", "blob:", "file:")


_HEADER_LOGO_STYLE = ("height:11px;max-width:32mm;object-fit:contain;display:block;"
                      "flex:none;")


def _header_logo(src: str | None) -> str:
    # Only inline PNG/JPEG data URIs: the header is rendered outside the routed page.
    if not src or not src.startswith(("data:image/png;base64,", "data:image/jpeg;base64,")):
        return ""
    return f'<img src="{escape(src)}" alt="" style="{_HEADER_LOGO_STYLE}">'


def header_template(left: str = "", right: str = "", left_logo: str | None = None,
                    right_logo: str | None = None) -> str:
    """Running header: [consultant logo] left text ............ right text [client logo]."""
    ll, rl = _header_logo(left_logo), _header_logo(right_logo)
    if not left and not right and not ll and not rl:
        return "<span></span>"
    return (
        '<div style="width:100%;font-size:7.5px;font-family:\'Archivo\',Arial,sans-serif;'
        'color:#5E6970;padding:0 16mm 4px;margin:0;border-bottom:0.5px solid #D8E0E4;'
        'display:flex;justify-content:space-between;align-items:center;gap:12px;">'
        '<span style="display:flex;align-items:center;gap:7px;min-width:0;">'
        f'{ll}<span style="font-weight:600;color:#2C3A45;">{escape(left)}</span></span>'
        '<span style="display:flex;align-items:center;gap:7px;min-width:0;text-align:right;">'
        f'<span>{escape(right)}</span>{rl}</span>'
        '</div>'
    )


def footer_template(classification: str, footer: str | None = None, lang: str = "en") -> str:
    lang = norm_lang(lang)
    default_msg = (
        f"{classification} — hanya untuk penerima yang berhak"
        if lang == "id"
        else f"{classification} — intended recipient only"
    )
    text = footer or default_msg
    page_label = (
        'Halaman <span class="pageNumber"></span> dari <span class="totalPages"></span>'
        if lang == "id"
        else 'Page <span class="pageNumber"></span> of <span class="totalPages"></span>'
    )
    return (
        '<div style="width:100%;font-size:7.5px;font-family:\'Archivo\',Arial,sans-serif;'
        'color:#5E6970;padding:4px 16mm 0;border-top:0.5px solid #D8E0E4;'
        'display:flex;justify-content:space-between;align-items:center;">'
        f'<span>{escape(text)}</span>'
        f'<span>{page_label}</span>'
        '</div>'
    )


def host_outlines(lang: str = "en", is_retest: bool = False) -> list[tuple[str, int | str]]:
    """Anchor-resolved bookmarks matching the host report sections (localized)."""
    lang = norm_lang(lang)
    items: list[tuple[str, int | str]] = [
        ("Cover", 0),
        # Page 1 is always the TOC (the cover is its own part); "#toc" has no link to it,
        # so Chromium writes no destination for it.
        (tr(lang, "toc_title"), 1),
    ]
    if is_retest:
        items.extend([
            (tr(lang, "toc_retest_cmp"), "#retest-comparison"),
            (tr(lang, "toc_retest_st"), "#retest-status"),
        ])
    items.extend([
        (tr(lang, "toc_summary"), "#summary"),
        (tr(lang, "toc_priorities"), "#priorities"),
        (tr(lang, "toc_overview"), "#findings-overview"),
        (tr(lang, "toc_details"), "#finding-details"),
        (tr(lang, "toc_apx_a"), "#appendix-a"),
        (tr(lang, "toc_apx_b"), "#appendix-b"),
        (tr(lang, "toc_apx_c"), "#appendix-c"),
        (tr(lang, "toc_apx_d"), "#appendix-d"),
    ])
    return items


def rollup_outlines(lang: str = "en", is_retest: bool = False) -> list[tuple[str, int | str]]:
    """Anchor-resolved bookmarks matching the executive roll-up report sections."""
    lang = norm_lang(lang)
    items: list[tuple[str, int | str]] = [
        ("Cover", 0),
        (tr(lang, "toc_title"), 1),
        (tr(lang, "rollup_toc_1"), "#sec-kpis"),
        (tr(lang, "rollup_toc_2"), "#sec-hosts"),
        (tr(lang, "rollup_toc_3"), "#sec-top"),
    ]
    if is_retest:
        items.append((tr(lang, "rollup_toc_4"), "#sec-retest"))
    return items


def _resolve_outline_page(writer: PdfWriter, target: int | str) -> int | None:
    total = len(writer.pages)
    if total == 0:
        return None
    if isinstance(target, int):
        return max(0, min(total - 1, target))
    anchor = target.lstrip("#")
    # Chromium writes destination names as PDF names, so pypdf reports "/summary", not
    # "summary". Look up both spellings. Chromium also only emits a destination for an
    # anchor something links to, so a bookmark target must be linked from the TOC.
    dests = writer.named_destinations
    dest = dests.get(anchor) or dests.get("/" + anchor)
    if dest is None:
        return None
    try:
        idx = writer.get_destination_page_number(dest)
    except Exception:  # noqa: BLE001
        return None
    if idx is None:
        return None
    return max(0, min(total - 1, idx))


def _merge(
    parts: tuple[bytes, ...],
    tmp: Path,
    out: Path,
    outlines: list[tuple[str, int | str]] | None = None,
    metadata: dict[str, Any] | None = None,
) -> int:
    """Concatenate PDF ``parts`` into ``out`` (written via ``tmp``), keeping internal links."""
    w = PdfWriter()
    for data in parts:
        w.append(PdfReader(io.BytesIO(data)), import_outline=False)
    if outlines and len(w.pages) > 0:
        for title, target in outlines:
            idx = _resolve_outline_page(w, target)
            if idx is not None:
                w.add_outline_item(title=title, page_number=idx)
    info = {
        "/Creator": "Nessus Report Generator",
        "/Producer": "Chromium + pypdf",
    }
    if metadata:
        for k, v in metadata.items():
            if v:
                info[k] = str(v)
    w.add_metadata(info)
    try:
        w.compress_identical_objects(remove_duplicates=True, remove_unreferenced=True)
    except TypeError:
        try:
            w.compress_identical_objects(remove_identicals=True, remove_orphans=True)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001 - best-effort font/object deduplication
        pass
    with tmp.open("wb") as fh:
        w.write(fh)
    tmp.replace(out)
    return out.stat().st_size


class PdfRenderer:
    """Shared lazy headless Chromium browser with concurrency semaphore, idle shutdown,
    periodic recycling, and automatic crash recovery.
    """

    def __init__(
        self,
        max_concurrent: int = 4,
        idle_timeout: float = 300.0,
        max_renders: int = 250,
        lazy: bool = False,
        pdf_timeout: float = 120.0,
    ) -> None:
        self._max_concurrent = max(1, max_concurrent)
        self._idle_timeout = idle_timeout
        self._max_renders = max_renders
        self._lazy = lazy
        self._pdf_timeout = pdf_timeout
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self._launch_lock: asyncio.Lock | None = None
        self._sem: asyncio.Semaphore | None = None
        self._active = 0
        self._renders_since_launch = 0
        self._last_used = 0.0
        self._reaper_task: asyncio.Task | None = None
        self._closed = False

    async def __aenter__(self) -> PdfRenderer:
        self._closed = False
        self._launch_lock = asyncio.Lock()
        self._sem = asyncio.Semaphore(self._max_concurrent)
        if not self._lazy:
            await self._ensure_browser()
        if self._idle_timeout > 0:
            self._reaper_task = asyncio.create_task(self._idle_reaper())
        return self

    async def __aexit__(self, *exc) -> None:
        self._closed = True
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            await asyncio.gather(self._reaper_task, return_exceptions=True)
            self._reaper_task = None
        await self._close_browser()

    async def _close_browser(self) -> None:
        browser, pw = self._browser, self._pw
        self._browser, self._pw = None, None
        try:
            if browser is not None:
                await browser.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if pw is not None:
                await pw.stop()
        except Exception:  # noqa: BLE001
            pass

    async def _ensure_browser(self) -> Browser:
        assert self._launch_lock is not None, "use PdfRenderer as an async context manager"
        async with self._launch_lock:
            if (
                self._browser is not None
                and self._browser.is_connected()
                and (
                    self._max_renders <= 0
                    or self._renders_since_launch < self._max_renders
                    or self._active > 1
                )
            ):
                return self._browser
            if self._browser is not None:
                await self._close_browser()
            pw = await async_playwright().start()
            try:
                browser = await pw.chromium.launch(args=_CHROME_ARGS)
            except BaseException:
                await pw.stop()
                raise
            self._pw = pw
            self._browser = browser
            self._renders_since_launch = 0
            self._last_used = time.monotonic()
            return browser

    async def _idle_reaper(self) -> None:
        interval = max(5.0, min(30.0, self._idle_timeout / 4))
        while not self._closed:
            await asyncio.sleep(interval)
            if (
                self._browser is not None
                and self._active == 0
                and (time.monotonic() - self._last_used) >= self._idle_timeout
            ):
                async with self._launch_lock:
                    if (
                        self._browser is not None
                        and self._active == 0
                        and (time.monotonic() - self._last_used) >= self._idle_timeout
                    ):
                        log.info("Closing idle Chromium browser after %.0fs", self._idle_timeout)
                        await self._close_browser()

    async def render(
        self,
        html: str,
        out: Path,
        classification: str = DEFAULT_CLASSIFICATION,
        footer: str | None = None,
        *,
        cover_html: str | None = None,
        header_left: str = "",
        header_right: str = "",
        lang: str = "en",
        outlines: list[tuple[str, int | str]] | None = None,
        metadata: dict[str, Any] | None = None,
        header_logos: tuple[str | None, str | None] = (None, None),
    ) -> int:
        assert self._sem is not None and self._launch_lock is not None, (
            "use PdfRenderer as an async context manager"
        )
        lang = norm_lang(lang)
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(f"{out.name}.{uuid.uuid4().hex}.tmp")
        async with self._sem:
            self._active += 1
            try:
                cover, body = await self._render_parts_with_retry(
                    html, cover_html, classification, footer, header_left, header_right, lang,
                    header_logos,
                )
                self._renders_since_launch += 1
                self._last_used = time.monotonic()
                # pypdf is CPU-bound: merge off the event loop so other workers keep running.
                if metadata is not None:
                    return await asyncio.to_thread(
                        _merge, (cover, body), tmp, out, outlines, metadata
                    )
                if outlines:
                    return await asyncio.to_thread(_merge, (cover, body), tmp, out, outlines)
                return await asyncio.to_thread(_merge, (cover, body), tmp, out)
            finally:
                self._active -= 1
                self._last_used = time.monotonic()
                tmp.unlink(missing_ok=True)

    async def _render_parts_with_retry(
        self,
        html: str,
        cover_html: str | None,
        classification: str,
        footer: str | None,
        header_left: str,
        header_right: str,
        lang: str,
        header_logos: tuple[str | None, str | None] = (None, None),
    ) -> tuple[bytes, bytes]:
        for attempt in range(2):
            browser = await self._ensure_browser()
            try:
                if cover_html is not None:
                    cover = await self._pdf_html(browser, cover_html)
                else:
                    cover = await self._pdf(
                        browser, html, ".cover", classification, cover=True, footer=footer, lang=lang,
                    )
                body = await self._pdf(
                    browser,
                    html,
                    ".cover",
                    classification,
                    cover=False,
                    footer=footer,
                    header_left=header_left,
                    header_right=header_right,
                    lang=lang,
                    header_logos=header_logos,
                )
                return cover, body
            except asyncio.CancelledError:
                raise
            except Exception:
                if attempt == 0 and not browser.is_connected():
                    log.warning("Chromium crashed mid-render; relaunching browser")
                    async with self._launch_lock:
                        if self._browser is browser:
                            await self._close_browser()
                    continue
                raise
        raise RuntimeError("unreachable")

    @staticmethod
    async def _guard_routes(page) -> None:
        async def _route(route: Route) -> None:
            url = route.request.url.lower()
            if url.startswith(_ALLOWED_SCHEMES):
                await route.continue_()
            else:
                await route.abort()

        await page.route("**/*", _route)

    @staticmethod
    async def _safe_close_page(page) -> None:
        try:
            task = asyncio.ensure_future(page.close())
            task.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
            await asyncio.shield(task)
        except Exception:  # noqa: BLE001
            pass

    async def _pdf_html(self, browser: Browser, html: str) -> bytes:
        page = await browser.new_page()
        try:
            await self._guard_routes(page)
            await asyncio.wait_for(page.set_content(html, wait_until="load"), timeout=self._pdf_timeout)
            return await asyncio.wait_for(
                page.pdf(format="A4", print_background=True, prefer_css_page_size=True),
                timeout=self._pdf_timeout,
            )
        finally:
            await self._safe_close_page(page)

    async def _pdf(
        self,
        browser: Browser,
        html: str,
        sel: str,
        classification: str,
        cover: bool,
        footer: str | None = None,
        header_left: str = "",
        header_right: str = "",
        lang: str = "en",
        header_logos: tuple[str | None, str | None] = (None, None),
    ) -> bytes:
        """Render only the cover (no header/footer) or only the body (numbered footer)."""
        lang = norm_lang(lang)
        hide = f"body > :not({sel}){{display:none !important}}" if cover else f"{sel}{{display:none !important}}"
        page = await browser.new_page()
        try:
            await self._guard_routes(page)
            await asyncio.wait_for(page.set_content(html, wait_until="load"), timeout=self._pdf_timeout)
            await asyncio.wait_for(page.add_style_tag(content=hide), timeout=self._pdf_timeout)
            if cover:
                return await asyncio.wait_for(
                    page.pdf(format="A4", print_background=True, prefer_css_page_size=True),
                    timeout=self._pdf_timeout,
                )
            ft = (
                footer_template(classification, footer)
                if lang == "en"
                else footer_template(classification, footer, lang)
            )
            return await asyncio.wait_for(
                page.pdf(
                    format="A4",
                    print_background=True,
                    prefer_css_page_size=True,
                    display_header_footer=True,
                    header_template=header_template(header_left, header_right, *header_logos),
                    footer_template=ft,
                ),
                timeout=self._pdf_timeout,
            )
        finally:
            await self._safe_close_page(page)
