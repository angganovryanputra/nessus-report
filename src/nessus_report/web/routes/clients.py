from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from nessus_report.db.models import Client, User
from nessus_report.db.models import Request as Req
from nessus_report.engine.render.context import CONSULTANT_DEFAULT
from nessus_report.engine.render.html import render_cover_preview_html
from nessus_report.services.audit import record_event
from nessus_report.services.clients import (
    BRAND_COLOR,
    COVERS,
    ClientFormError,
    clean_language,
    clean_report_text,
    delete_impact,
    validate_client,
)
from nessus_report.services.generate import _logo, _setting, sample_context
from nessus_report.services.images import ImageError, asset_path, delete_image, save_image
from nessus_report.services.storage import ClientHasRequestsError, RequestBusyError, delete_client
from nessus_report.web.auth import (
    flash,
    get_session,
    require_admin,
    require_operator,
    require_user,
)
from nessus_report.web.templating import read_upload, render

router = APIRouter()

DUPLICATE = "A client with this name already exists."


TEXT_KEYS = ("report_title", "footer_text", "doc_number_pattern", "default_classification")


def _blank_text() -> dict[str, str]:
    return {k: "" for k in TEXT_KEYS}


def _get_client(session: Session, client_id: int) -> Client:
    client = session.get(Client, client_id)
    if client is None:
        raise HTTPException(status_code=404)
    return client


def _form(request: Request, client: Client | None, values: dict, status_code: int = 200,
          error: str | None = None):
    return render(request, "client_form.html", status_code, client=client, values=values,
                  covers=COVERS, error=error)


async def _save(request: Request, session: Session, client: Client | None, name: str,
                brand_color: str, default_cover: str, logo: UploadFile | None,
                cover_image: UploadFile | None, remove_logo: bool, remove_cover: bool,
                text: dict[str, str], report_language: str = "en"):
    settings = request.app.state.settings
    lang = clean_language(report_language)
    values = {"name": name, "brand_color": brand_color, "default_cover": default_cover,
              "report_language": lang, **text}
    try:
        fields = validate_client(name, brand_color, default_cover)
        texts = clean_report_text(text)
        logo_data = await read_upload(logo)
        cover_data = await read_upload(cover_image)
        taken = session.scalar(select(Client.id).where(
            Client.name == fields.name, Client.id != (client.id if client else -1)))
        if taken is not None:
            raise ClientFormError(DUPLICATE)
        new_logo = await asyncio.to_thread(save_image, settings, logo_data, max_dim=800, trim=True) if logo_data else None
        try:
            new_cover = (
                await asyncio.to_thread(save_image, settings, cover_data, max_dim=2480, prefer_jpeg=True)
                if cover_data
                else None
            )
        except ImageError:
            delete_image(settings, new_logo)
            raise
    except (ClientFormError, ImageError) as e:
        return _form(request, client, values, 400, str(e))

    is_new = client is None
    if is_new:
        client = Client()
        session.add(client)
    old_logo, old_cover = client.logo_path, client.cover_image_path
    client.name, client.brand_color = fields.name, fields.brand_color
    client.default_cover = fields.default_cover
    client.report_language = lang
    for key, val in texts.items():
        setattr(client, key, val)
    if new_logo or remove_logo:
        client.logo_path = new_logo
    if new_cover or remove_cover:
        client.cover_image_path = new_cover
    stale_rollups: list[str] = []
    if not is_new:
        stale_rollups = [
            p for p in session.scalars(
                select(Req.rollup_pdf_path).where(Req.client_id == client.id, Req.rollup_pdf_path.is_not(None))
            ).all() if p
        ]
        session.execute(update(Req).where(Req.client_id == client.id).values(rollup_pdf_path=None))
    try:
        session.commit()
    except IntegrityError:  # lost a race on the unique name
        session.rollback()
        delete_image(settings, new_logo)
        delete_image(settings, new_cover)
        return _form(request, None if is_new else client, values, 400, DUPLICATE)
    for rp in stale_rollups:
        try:
            Path(rp).unlink(missing_ok=True)
        except OSError:
            pass
    if client.logo_path != old_logo:
        delete_image(settings, old_logo)
    if client.cover_image_path != old_cover:
        delete_image(settings, old_cover)
    flash(request, f"Client {client.name} saved.")
    return RedirectResponse("/clients", status_code=303)


@router.get("/clients")
def list_clients(request: Request, _: User = Depends(require_user),
                 session: Session = Depends(get_session)):
    clients = list(session.scalars(select(Client).order_by(Client.name)))
    return render(request, "clients_list.html", clients=clients)


@router.get("/clients/new")
def new_client(request: Request, _: User = Depends(require_operator)):
    return _form(request, None, {"name": "", "brand_color": "#0B6E79", "default_cover": "A",
                                 "report_language": "en", **_blank_text()})


@router.post("/clients")
async def create_client(request: Request, name: str = Form(""), brand_color: str = Form(""),
                        default_cover: str = Form(""), report_language: str = Form("en"),
                        logo: UploadFile | None = File(None),
                        cover_image: UploadFile | None = File(None),
                        report_title: str = Form(""), footer_text: str = Form(""),
                        doc_number_pattern: str = Form(""),
                        default_classification: str = Form(""),
                        _: User = Depends(require_operator),
                        session: Session = Depends(get_session)):
    return await _save(request, session, None, name, brand_color, default_cover, logo,
                       cover_image, False, False,
                       dict(report_title=report_title, footer_text=footer_text,
                            doc_number_pattern=doc_number_pattern,
                            default_classification=default_classification),
                       report_language=report_language)


@router.get("/clients/{client_id}/edit")
def edit_client(request: Request, client_id: int, _: User = Depends(require_operator),
                session: Session = Depends(get_session)):
    c = _get_client(session, client_id)
    return _form(request, c, {"name": c.name, "brand_color": c.brand_color,
                              "default_cover": c.default_cover,
                              "report_language": c.report_language or "en",
                              **{k: getattr(c, k) or "" for k in TEXT_KEYS}})


@router.post("/clients/{client_id}")
async def update_client(request: Request, client_id: int, name: str = Form(""),
                        brand_color: str = Form(""), default_cover: str = Form(""),
                        report_language: str = Form("en"),
                        logo: UploadFile | None = File(None),
                        cover_image: UploadFile | None = File(None),
                        remove_logo: bool = Form(False), remove_cover: bool = Form(False),
                        report_title: str = Form(""), footer_text: str = Form(""),
                        doc_number_pattern: str = Form(""),
                        default_classification: str = Form(""),
                        _: User = Depends(require_operator),
                        session: Session = Depends(get_session)):
    client = _get_client(session, client_id)
    return await _save(request, session, client, name, brand_color, default_cover, logo,
                       cover_image, remove_logo, remove_cover,
                       dict(report_title=report_title, footer_text=footer_text,
                            doc_number_pattern=doc_number_pattern,
                            default_classification=default_classification),
                       report_language=report_language)


# The cover needs inline <style>, style="" attributes and data: fonts/images, which the app CSP
# blocks, so this route sends its own, stricter-in-other-ways policy (no scripts at all).
_PREVIEW_HEADERS = {
    "X-Frame-Options": "SAMEORIGIN",
    "Content-Security-Policy": (
        "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
    ),
}


@router.get("/clients/{client_id}/cover-preview")
def cover_preview(request: Request, client_id: int, cover: str = "", lang: str = "",
                  color: str = "",
                  _: User = Depends(require_user), session: Session = Depends(get_session)):
    client = _get_client(session, client_id)
    settings = request.app.state.settings
    if cover not in COVERS:
        cover = client.default_cover if client.default_cover in COVERS else "A"
    resolved_lang = clean_language(lang) if lang else clean_language(client.report_language)
    ctx = sample_context(
        client,
        _setting(session, "consultant_name") or CONSULTANT_DEFAULT,
        _logo(settings, _setting(session, "consultant_logo_path")),
        _logo(settings, client.logo_path),
        _logo(settings, client.cover_image_path),
        cover,
        language=resolved_lang,
        # The live preview fires on partial hex while typing: ignore anything invalid.
        brand_color=color.upper() if BRAND_COLOR.fullmatch(color) else None,
    )
    return HTMLResponse(render_cover_preview_html(ctx), headers=_PREVIEW_HEADERS)


@router.get("/clients/{client_id}/delete")
def confirm_delete(request: Request, client_id: int, _: User = Depends(require_admin),
                   session: Session = Depends(get_session)):
    client = _get_client(session, client_id)
    return render(request, "client_delete.html", client=client,
                  impact=delete_impact(session, client_id))


@router.post("/clients/{client_id}/delete")
def do_delete(request: Request, client_id: int, force: bool = Form(False),
              me: User = Depends(require_admin), session: Session = Depends(get_session)):
    client = _get_client(session, client_id)
    name = client.name
    try:
        delete_client(session, request.app.state.settings, client_id, force=force, allow_busy=False)
    except ClientHasRequestsError:
        session.rollback()
        return render(request, "client_delete.html", 400, client=client,
                      impact=delete_impact(session, client_id),
                      error="Tick the box to confirm that the requests will be deleted too.")
    except RequestBusyError:
        session.rollback()
        return render(request, "client_delete.html", 409, client=client,
                      impact=delete_impact(session, client_id),
                      error="A request for this client is still being processed. Try again when it finishes.")
    record_event(
        session,
        action="client.delete",
        actor=me,
        target_type="client",
        target_id=client_id,
        detail=f"name={name}",
        request=request,
    )
    session.commit()
    flash(request, f"Client {name} deleted.")
    return RedirectResponse("/clients", status_code=303)


@router.get("/assets/{name}")
def asset(request: Request, name: str, _: User = Depends(require_user)):
    p = asset_path(request.app.state.settings, name)
    if p is None or not p.is_file():
        raise HTTPException(status_code=404)
    media = "image/png" if name.endswith(".png") else "image/jpeg"
    return FileResponse(
        p,
        media_type=media,
        headers={"Cache-Control": "private, max-age=31536000, immutable"},
    )
