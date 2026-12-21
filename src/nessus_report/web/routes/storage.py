"""Storage page: disk usage, per-request local file sizes, bulk "Delete local files"."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from nessus_report.db.models import User
from nessus_report.services.audit import record_event
from nessus_report.services.storage import (
    RequestBusyError,
    delete_request_files,
    disk_usage,
    request_file_sizes,
)
from nessus_report.web.auth import flash, get_session, require_admin, require_user
from nessus_report.web.routes.requests import BUSY_MESSAGE, KINDS, STATUS_LABELS
from nessus_report.web.templating import render

router = APIRouter(prefix="/storage")


@router.get("")
def storage_page(request: Request, _: User = Depends(require_user),
                 session: Session = Depends(get_session)):
    settings = request.app.state.settings
    return render(request, "storage.html", disk=disk_usage(settings, use_cache=True),
                  rows=request_file_sizes(session, settings), kinds=KINDS, labels=STATUS_LABELS)


@router.post("/delete-files")
def bulk_delete_files(request: Request, request_id: list[int] = Form([]),
                      me: User = Depends(require_admin), session: Session = Depends(get_session)):
    settings = request.app.state.settings
    if not request_id:
        flash(request, "Select at least one request.")
        return RedirectResponse("/storage", status_code=303)
    freed, done, busy = 0, 0, 0
    for rid in dict.fromkeys(request_id):
        try:
            freed += delete_request_files(session, settings, rid)
            done += 1
        except RequestBusyError:
            session.rollback()
            busy += 1
        except LookupError:
            session.rollback()
    record_event(
        session,
        action="storage.bulk_delete_files",
        actor=me,
        detail=f"requests={done}, busy_skipped={busy}, freed_bytes={freed}",
        request=request,
    )
    session.commit()
    flash(request, f"Local files deleted for {done} request{'s' if done != 1 else ''} "
                   f"({freed / (1024 * 1024):.1f} MB freed).")
    if busy:
        flash(request, f"{busy} request{'s were' if busy != 1 else ' was'} skipped. {BUSY_MESSAGE}")
    return RedirectResponse("/storage", status_code=303)
