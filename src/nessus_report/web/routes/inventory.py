from __future__ import annotations

import asyncio
import csv

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from nessus_report.db.models import Client, InventoryEntry, User
from nessus_report.services.inventory import (
    InventoryError,
    export_inventory_csv,
    import_inventory_csv,
    parse_bulk_names,
    set_client_names,
)
from nessus_report.web.auth import flash, form_max_fields, get_session, require_operator, require_user
from nessus_report.web.templating import read_upload, render

router = APIRouter(prefix="/clients/{client_id}/inventory")

MAX_CSV_BYTES = 5 * 1024 * 1024


def _client(session: Session, client_id: int) -> Client:
    client = session.get(Client, client_id)
    if client is None:
        raise HTTPException(status_code=404)
    return client


def _back(client_id: int) -> RedirectResponse:
    return RedirectResponse(f"/clients/{client_id}/inventory", status_code=303)


def _page(request: Request, session: Session, client: Client, status_code: int = 200,
          error: str | None = None):
    entries = list(session.scalars(select(InventoryEntry).where(
        InventoryEntry.client_id == client.id).order_by(InventoryEntry.ip)))
    return render(request, "inventory.html", status_code, client=client, entries=entries,
                  error=error)


@router.get("")
def inventory(request: Request, client_id: int, _: User = Depends(require_user),
              session: Session = Depends(get_session)):
    return _page(request, session, _client(session, client_id))


@router.post("")
async def save_table(request: Request, client_id: int, _: User = Depends(require_operator)):
    form = await request.form(max_fields=form_max_fields(request))
    ip = form.getlist("ip")
    server_name = form.getlist("server_name")
    factory = request.app.state.session_factory
    if (
        len(ip) != len(server_name)
        or not all(isinstance(x, str) for x in [*ip, *server_name])
    ):
        with factory() as session:
            client = _client(session, client_id)
            return _page(request, session, client, 400, "The table could not be read. Reload and try again.")
    names = {i.strip(): n for i, n in zip(ip, server_name, strict=True) if i.strip()}

    def _save():
        with factory() as session:
            client = _client(session, client_id)
            set_client_names(session, client.id, names)
            session.commit()
            return client.id

    cid = await asyncio.to_thread(_save)
    flash(request, "Inventory saved.")
    return _back(cid)


@router.post("/paste")
def paste(request: Request, client_id: int, bulk: str = Form(""),
          _: User = Depends(require_operator), session: Session = Depends(get_session)):
    client = _client(session, client_id)
    names = parse_bulk_names(bulk)
    set_client_names(session, client.id, names)
    session.commit()
    flash(request, f"{len(names)} server names saved.")
    return _back(client.id)


@router.get("/export")
def export(client_id: int, _: User = Depends(require_user),
           session: Session = Depends(get_session)):
    client = _client(session, client_id)
    return Response(
        export_inventory_csv(session, client.id), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="inventory-{client.id}.csv"'},
    )


@router.post("/import")
async def import_csv(request: Request, client_id: int, file: UploadFile | None = File(None),
                     _: User = Depends(require_operator), session: Session = Depends(get_session)):
    client = _client(session, client_id)
    data = await read_upload(file, MAX_CSV_BYTES)
    if data is None:
        return _page(request, session, client, 400, "Choose a CSV file to import.")
    if len(data) > MAX_CSV_BYTES:
        return _page(request, session, client, 400, "CSV files must be 5 MB or smaller.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _page(request, session, client, 400, "The CSV file must be UTF-8 text.")

    factory = request.app.state.session_factory

    def _run_import() -> int:
        with factory() as db:
            n = import_inventory_csv(db, client_id, text)
            db.commit()
            return n

    try:
        n = await asyncio.to_thread(_run_import)
    except InventoryError as e:
        return _page(request, session, client, 400, str(e))
    except csv.Error:
        return _page(request, session, client, 400, "The CSV file could not be read.")
    flash(request, f"{n} rows imported.")
    return _back(client.id)
