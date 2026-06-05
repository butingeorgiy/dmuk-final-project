from __future__ import annotations

import urllib.parse

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from app import deps
from app.services import share_service
from app.templating import templates

router = APIRouter(tags=["web"], include_in_schema=False)

def _not_found(request: Request):
    return templates.TemplateResponse(
        request, "share_not_found.html", {"current_user": None}, status_code=404
    )

def _render_view(request: Request, view: share_service.ShareView, token: str, password):
    if view.status == "text":
        ctx = {
            "current_user": None,
            "view_status": "text",
            "token": token,
            "item_name": view.item.original_name,
            "secret_text": view.text,
        }
    elif view.status == "file":
        ctx = {
            "current_user": None,
            "view_status": "file",
            "token": token,
            "item_name": view.item.original_name,
            "password": password,
        }
    else:
        ctx = {"current_user": None, "view_status": "password", "token": token, "password": None}
    return templates.TemplateResponse(request, "share_public.html", ctx)

@router.get("/s/{token}", response_class=HTMLResponse)
def open_share(token: str, request: Request, db: Session = Depends(deps.get_db)):
    ip = deps.get_client_ip(request)
    try:
        view = share_service.view_share(db, token=token, password=None, ip=ip)
    except share_service.ShareNotAvailable:
        return _not_found(request)
    return _render_view(request, view, token, None)

@router.post("/s/{token}", response_class=HTMLResponse)
def submit_password(
    token: str,
    request: Request,
    password: str = Form(""),
    db: Session = Depends(deps.get_db),
):
    ip = deps.get_client_ip(request)
    try:
        view = share_service.view_share(db, token=token, password=password, ip=ip)
    except share_service.ShareNotAvailable:
        return _not_found(request)
    except share_service.ShareBadPassword:
        return templates.TemplateResponse(
            request,
            "share_public.html",
            {
                "current_user": None,
                "view_status": "password",
                "token": token,
                "password": None,
                "error": "Incorrect password. Please try again.",
            },
            status_code=401,
        )
    return _render_view(request, view, token, password)

@router.post("/s/{token}/download")
def download_share(
    token: str,
    request: Request,
    password: str = Form(""),
    db: Session = Depends(deps.get_db),
):
    ip = deps.get_client_ip(request)
    try:
        filename, data = share_service.download_share(
            db, token=token, password=(password or None), ip=ip
        )
    except share_service.ShareNotAvailable:
        return _not_found(request)
    except share_service.ShareBadPassword:
        return templates.TemplateResponse(
            request,
            "share_public.html",
            {
                "current_user": None,
                "view_status": "password",
                "token": token,
                "password": None,
                "error": "Incorrect password. Please try again.",
            },
            status_code=401,
        )
    quoted = urllib.parse.quote(filename)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quoted}"},
    )
