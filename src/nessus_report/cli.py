from __future__ import annotations

import asyncio
import base64
import csv
from datetime import date
from pathlib import Path
from typing import Optional

import typer

from .engine.analytics import build_summary
from .engine.parser import NessusParseError, iter_hosts
from .engine.remediation import os_family
from .engine.render.context import (CONSULTANT_DEFAULT, DEFAULT_BRAND, ReportContext,
                                    build_filename)
from .engine.render.html import render_report_html
from .engine.render.pdf import PdfRenderer
from .engine.validate import reconcile

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Nessus report generator.")

_MIME = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg"}


def logo_data_uri(path: Path) -> str:
    """PNG/JPEG file -> data URI (type sniffed from magic bytes, not the extension)."""
    data = Path(path).read_bytes()
    for magic, mime in _MIME.items():
        if data.startswith(magic):
            return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"
    raise typer.BadParameter(f"{path}: logo must be a PNG or JPEG image")


def read_names(path: Path) -> dict[str, str]:
    """CSV with columns ip,name; a header row is optional."""
    names: dict[str, str] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.reader(fh):
            if len(row) < 2 or not row[0].strip():
                continue
            ip, name = row[0].strip(), row[1].strip()
            if ip.lower() == "ip" and name.lower() == "name":
                continue
            names[ip] = name
    return names


async def _run(hosts, ctx_kw, out_dir: Path, names: dict[str, str], workers: int) -> int:
    failed = 0
    queue: asyncio.Queue = asyncio.Queue()
    for h in hosts:
        queue.put_nowait(h)

    async def worker(r: PdfRenderer) -> None:
        nonlocal failed
        while True:
            try:
                host = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                summary = build_summary(host)
                result = reconcile(host, summary)
                if not result.ok:
                    failed += 1
                    typer.echo(f"FAIL {host.ip} " + "; ".join(result.errors))
                    continue
                server = names.get(host.ip)
                ctx = ReportContext(
                    **ctx_kw, report_date=date.today(), server_name=server, host=host,
                    summary=summary, os_family=os_family(host.os))
                out = out_dir / build_filename(host.ip, server, False)
                await r.render(render_report_html(ctx), out, ctx.classification)
                typer.echo(f"OK {host.ip} {out.name}")
            except Exception as e:  # one bad host must not stop the batch
                failed += 1
                typer.echo(f"FAIL {host.ip} {type(e).__name__}: {e}")

    # `workers` concurrent workers, each owning a single PdfRenderer (browser).
    n = max(1, min(workers, len(hosts) or 1))
    renderers = [PdfRenderer() for _ in range(n)]
    started: list[PdfRenderer] = []
    try:
        for r in renderers:
            await r.__aenter__()
            started.append(r)
        await asyncio.gather(*(worker(r) for r in renderers))
    finally:
        await asyncio.gather(*(r.__aexit__(None, None, None) for r in started),
                             return_exceptions=True)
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
    cover: str = typer.Option("A", "--cover", help="Cover style A, B or C"),
    client_logo: Optional[Path] = typer.Option(None, "--client-logo"),
    consultant_logo: Optional[Path] = typer.Option(None, "--consultant-logo"),
    hosts: Optional[str] = typer.Option(None, "--hosts", help="Comma-separated IPs to include"),
    names: Optional[Path] = typer.Option(None, "--names", help="CSV: ip,name"),
    classification: str = typer.Option("Confidential", "--classification"),
    workers: int = typer.Option(4, "--workers", min=1),
) -> None:
    """Generate one PDF report per host."""
    cover = cover.upper()
    if cover not in ("A", "B", "C"):
        raise typer.BadParameter("must be A, B or C", param_hint="--cover")
    wanted = {h.strip() for h in hosts.split(",") if h.strip()} if hosts else None
    name_map = read_names(names) if names else {}
    ctx_kw = dict(
        consultant_name=consultant_name,
        consultant_logo=logo_data_uri(consultant_logo) if consultant_logo else None,
        client_name=client_name,
        client_logo=logo_data_uri(client_logo) if client_logo else None,
        brand_color=DEFAULT_BRAND, cover_image=None, cover=cover, doc_number=None,
        assessor=None, classification=classification)
    try:
        selected = [h for h in iter_hosts(file) if wanted is None or h.ip in wanted]
    except NessusParseError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2)
    except Exception as e:  # malformed XML etc.
        typer.echo(f"error: cannot read {file.name}: {e}", err=True)
        raise typer.Exit(2)
    out.mkdir(parents=True, exist_ok=True)
    failed = asyncio.run(_run(selected, ctx_kw, out, name_map, workers))
    if failed:
        raise typer.Exit(1)
