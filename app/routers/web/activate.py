from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app import deps
from app.core.qr import data_uri
from app.services import user_service
from app.templating import templates

router = APIRouter(tags=["web"], include_in_schema=False)

def _render_invalid(request: Request):
    return templates.TemplateResponse(
        request, "activate_invalid.html", {"current_user": None}, status_code=410
    )

@router.get("/activate/{token}", response_class=HTMLResponse)
def activate_page(token: str, request: Request, db: Session = Depends(deps.get_db)):
    try:
        _invite, user, secret, uri = user_service.prepare_activation(db, token)
    except user_service.ActivationError:
        return _render_invalid(request)
    db.commit()
    return templates.TemplateResponse(
        request,
        "activate.html",
        {
            "current_user": None,
            "token": token,
            "user_full_name": user.full_name,
            "totp_secret": secret,
            "qr_data_uri": data_uri(uri),
        },
    )

@router.post("/activate/{token}", response_class=HTMLResponse)
def activate_submit(
    token: str,
    request: Request,
    password: str = Form(...),
    password_confirm: str = Form(...),
    totp_code: str = Form(...),
    db: Session = Depends(deps.get_db),
):
    try:
        _invite, user, secret, uri = user_service.prepare_activation(db, token)
    except user_service.ActivationError:
        return _render_invalid(request)
    db.commit()

    error: str | None = None
    if password != password_confirm:
        error = "Passwords do not match."
    else:
        try:
            user_service.complete_activation(
                db,
                token=token,
                password=password,
                totp_code=totp_code,
                ip=deps.get_client_ip(request),
            )
            db.commit()
            return RedirectResponse(
                "/login?ok=Your+account+is+active.+Please+sign+in.", status_code=303
            )
        except user_service.ActivationError as exc:
            db.rollback()
            error = str(exc)

    return templates.TemplateResponse(
        request,
        "activate.html",
        {
            "current_user": None,
            "token": token,
            "user_full_name": user.full_name,
            "totp_secret": secret,
            "qr_data_uri": data_uri(uri),
            "error": error,
        },
        status_code=400,
    )
