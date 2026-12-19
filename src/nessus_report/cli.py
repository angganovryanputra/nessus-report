from __future__ import annotations

import asyncio
import csv
from datetime import date
from pathlib import Path
from typing import Optional

import typer

from .engine.analytics import build_summary
from .engine.parser import NessusParseError, iter_hosts
from .engine.remediation import os_family
from .engine.render.assets import default_consultant_logo_uri
from .engine.render.context import (
    CONSULTANT_DEFAULT,
    DEFAULT_BRAND,
    ReportContext,
    build_filename,
    host_header,
)
from .engine.render.covers import COVER_CODES, COVER_LIST
from .engine.render.html import render_cover_preview_html, render_report_html
from .engine.render.i18n import tr
from .engine.render.pdf import PdfRenderer, host_outlines
from .engine.validate import reconcile
from .services.clients import BRAND_COLOR
from .services.inventory import _norm

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Nessus report generator.")


def logo_data_uri(path: Path) -> str:
    """Logo file -> data URI, using the same conversion and margin trimming as uploads."""
    import base64

    from .services.images import ImageError, prepare_logo

    try:
        data, ext = prepare_logo(Path(path).read_bytes())
    except (ImageError, OSError) as e:
        raise typer.BadParameter(f"{path}: {e}") from e
    mime = "image/jpeg" if ext == "jpg" else "image/png"
    return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


def read_names(path: Path) -> dict[str, str]:
    """CSV with columns ip,name; a header row is optional."""
    names: dict[str, str] = {}
    try:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for row in csv.reader(fh):
                if len(row) < 2 or not row[0].strip():
                    continue
                ip_raw, name = row[0].strip(), row[1].strip()
                if ip_raw.lower() == "ip" and name.lower() in ("name", "server_name"):
                    continue
                ip = _norm(ip_raw) or ip_raw
                names[ip] = name
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise typer.BadParameter(f"could not read names CSV: {e}") from e
    return names


async def _run(hosts, ctx_kw, out_dir: Path, names: dict[str, str], workers: int) -> int:
    if not hosts:
        return 0
    failed = 0
    used_names: set[str] = set()
    jobs = []
    for idx, h in enumerate(hosts, 1):
        norm_ip = _norm(h.ip) or h.ip
        server = names.get(norm_ip) or names.get(h.ip)
        fname = build_filename(h.ip, server, False)
        if fname in used_names:
            stem = fname[:-4]
            fname = f"{stem}_{idx}.pdf"
            while fname in used_names:
                idx += 1
                fname = f"{stem}_{idx}.pdf"
        used_names.add(fname)
        jobs.append((h, server, out_dir / fname))

    queue: asyncio.Queue = asyncio.Queue()
    for job in jobs:
        queue.put_nowait(job)

    async def worker(r: PdfRenderer) -> None:
        nonlocal failed
        while True:
            try:
                host, server, out = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                summary = build_summary(host)
                result = reconcile(host, summary)
                if not result.ok:
                    failed += 1
                    typer.echo(f"FAIL {host.ip} " + "; ".join(result.errors))
                    continue
                ctx = ReportContext(
                    **ctx_kw, report_date=date.today(), server_name=server, host=host,
                    summary=summary, os_family=os_family(host.os))
                default_title = tr(ctx.language, "default_title")
                title = ctx.report_title or default_title
                outlines = host_outlines(ctx.language, False)
                metadata = {
                    "/Title": f"{title} — {host.ip}",
                    "/Author": ctx.consultant_name,
                    "/Subject": f"{ctx.client_name} ({ctx.classification})",
                }
                await r.render(
                    render_report_html(ctx),
                    out,
                    ctx.classification,
                    cover_html=render_cover_preview_html(ctx),
                    header_left=host_header(server, host),
                    header_right=f"{title} · {ctx.classification}",
                    lang=ctx.language,
                    outlines=outlines,
                    metadata=metadata,
                    header_logos=(ctx.consultant_logo, ctx.client_logo),
                )
                typer.echo(f"OK {host.ip} {out.name}")
            except Exception as e:  # one bad host must not stop the batch
                failed += 1
                typer.echo(f"FAIL {host.ip} {type(e).__name__}: {e}")

    n = max(1, min(workers, len(hosts)))
    async with PdfRenderer(max_concurrent=n, idle_timeout=0, lazy=True) as shared_renderer:
        await asyncio.gather(*(worker(shared_renderer) for _ in range(n)))
    return failed


@app.callback()
def _main() -> None:
    """Nessus report generator."""


@app.command()
def generate(
    file: Path = typer.Argument(..., exists=True, dir_okay=False, help="Nessus .nessus file"),
    out: Path = typer.Option(..., "--out", help="Output directory"),
    client_name: str = typer.Option("Client", "--client-name"),
    consultant_name: str = typer.Option(CONSULTANT_DEFAULT, "--consultant-name"),
    cover: str = typer.Option("A", "--cover", help="Cover style: " + ", ".join(f"{c.code} ({c.name})" for c in COVER_LIST)),
    lang: str = typer.Option("en", "--lang", help="Report language: en or id"),
    brand_color: str = typer.Option(DEFAULT_BRAND, "--brand-color", help="Cover colour as #RRGGBB"),
    client_logo: Optional[Path] = typer.Option(None, "--client-logo", exists=True, dir_okay=False),
    consultant_logo: Optional[Path] = typer.Option(None, "--consultant-logo", exists=True, dir_okay=False),
    hosts: Optional[str] = typer.Option(None, "--hosts", help="Comma-separated IPs to include"),
    names: Optional[Path] = typer.Option(None, "--names", exists=True, dir_okay=False, help="CSV: ip,name"),
    classification: str = typer.Option("Confidential", "--classification"),
    workers: int = typer.Option(4, "--workers", min=1),
) -> None:
    """Generate one PDF report per host."""
    cover = cover.upper()
    if cover not in COVER_CODES:
        raise typer.BadParameter("must be one of " + ", ".join(COVER_CODES), param_hint="--cover")
    lang_clean = lang.strip().lower()
    if lang_clean not in ("en", "id"):
        raise typer.BadParameter("must be en or id", param_hint="--lang")
    if not BRAND_COLOR.fullmatch(brand_color):
        raise typer.BadParameter("must be a hex colour such as #0B6E79", param_hint="--brand-color")
    brand_color = brand_color.upper()
    wanted = {_norm(h.strip()) or h.strip() for h in hosts.split(",") if h.strip()} if hosts else None
    name_map = read_names(names) if names else {}
    ctx_kw = dict(
        consultant_name=consultant_name,
        consultant_logo=(
            logo_data_uri(consultant_logo)
            if consultant_logo
            else default_consultant_logo_uri(consultant_name)
        ),
        client_name=client_name,
        client_logo=logo_data_uri(client_logo) if client_logo else None,
        brand_color=brand_color, cover_image=None, cover=cover, doc_number=None,
        assessor=None, classification=classification, language=lang_clean)
    try:
        selected = [
            h for h in iter_hosts(file)
            if wanted is None or h.ip in wanted or (_norm(h.ip) or h.ip) in wanted
        ]
    except NessusParseError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2) from e
    except Exception as e:  # malformed XML etc.
        typer.echo(f"error: cannot read {file.name}: {e}", err=True)
        raise typer.Exit(2) from e
    if not selected:
        typer.echo("No matching hosts found.")
        return
    out.mkdir(parents=True, exist_ok=True)
    failed = asyncio.run(_run(selected, ctx_kw, out, name_map, workers))
    if failed:
        raise typer.Exit(1)
