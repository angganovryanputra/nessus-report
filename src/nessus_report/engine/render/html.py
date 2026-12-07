from __future__ import annotations

import base64
from functools import lru_cache
from importlib.resources import files

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

from ..narratives import fmt_int
from .context import ReportContext
from .i18n import tr
from .views import build_view, date_long, date_short, fmt_epss, fmt_score
from .views_retest import build_retest_view
from .views_rollup import RollupContext, build_rollup_view

_PKG = "nessus_report.engine.render"

# (file, family, weight, stretch)
_FONTS = [
    ("Archivo-Variable.ttf", "Archivo", "100 900", "62% 125%"),
    ("IBMPlexMono-Regular.ttf", "IBM Plex Mono", "400", "100%"),
    ("IBMPlexMono-SemiBold.ttf", "IBM Plex Mono", "600", "100%"),
]


@lru_cache(maxsize=1)
def font_css() -> str:
    """@font-face rules with the bundled TTFs inlined as base64 (computed once)."""
    root = files(_PKG) / "fonts"
    rules = []
    for name, family, weight, stretch in _FONTS:
        data = base64.b64encode((root / name).read_bytes()).decode("ascii")
        rules.append(
            f"@font-face{{font-family:'{family}';font-style:normal;font-weight:{weight};"
            f"font-stretch:{stretch};src:url(data:font/ttf;base64,{data}) format('truetype');}}"
        )
    return "\n".join(rules)


@lru_cache(maxsize=1)
def report_css() -> str:
    return (files(_PKG) / "templates" / "report.css").read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def _env() -> Environment:
    env = Environment(loader=PackageLoader(_PKG), autoescape=True, undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(num=fmt_int, score=fmt_score, epss=fmt_epss, dlong=date_long,
                       dshort=date_short)
    env.globals["tr"] = tr
    return env


def render_report_html(ctx: ReportContext) -> str:
    view = build_view(ctx)
    retest = build_retest_view(ctx) if ctx.retest is not None else None
    if retest is not None:
        ref_map = {b.group_key: (b.finding_ref, b.anchor) for b in retest.details if b.group_key}
        for row in view.overview:
            if row.group_key in ref_map:
                row.finding_ref, row.anchor = ref_map[row.group_key]
            else:
                row.anchor = ""
    css = Markup(font_css() + "\n" + report_css())  # trusted, bundled with the package
    return _env().get_template("report.html.j2").render(ctx=ctx, v=view, r=retest, css=css)


def render_cover_preview_html(ctx: ReportContext) -> str:
    """Only the chosen cover, with the same fonts and CSS as the PDF (for the client page)."""
    view = build_view(ctx)
    css = Markup(font_css() + "\n" + report_css())  # trusted, bundled with the package
    return _env().get_template("cover_preview.html.j2").render(ctx=ctx, v=view, css=css)


def render_rollup_html(rctx: RollupContext) -> tuple[str, str]:
    """Return (cover_html, body_html) for a Consolidated Multi-Host Executive Roll-Up PDF."""
    cover_ctx, view = build_rollup_view(rctx)
    css = Markup(font_css() + "\n" + report_css())  # trusted, bundled with the package
    tmpl = _env().get_template("rollup.html.j2")
    cover_html = tmpl.render(ctx=cover_ctx, v=view, css=css, cover_only=True, body_only=False)
    body_html = tmpl.render(ctx=cover_ctx, v=view, css=css, cover_only=False, body_only=True)
    return cover_html, body_html
