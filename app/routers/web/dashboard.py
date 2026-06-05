from __future__ import annotations

import urllib.parse

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from app import deps
from app.models import ITEM_SECRET, User
from app.services import item_service
from app.templating import templates

router = APIRouter(tags=["web"], include_in_schema=False)

@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    items = item_service.list_items(db, user.id)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {"current_user": user, "active_nav": "dashboard", "items": items},
    )

@router.post("/dashboard/secrets")
def create_secret(
    request: Request,
    name: str = Form(...),
    content: str = Form(...),
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    item_service.create_secret(
        db, owner_id=user.id, name=name, plaintext=content, ip=deps.get_client_ip(request)
    )
    db.commit()
    return RedirectResponse("/dashboard?ok=Secret+created.", status_code=303)

@router.post("/dashboard/files")
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    data = await file.read()
    item_service.store_file(
        db,
        owner_id=user.id,
        filename=file.filename or "file",
        data=data,
        ip=deps.get_client_ip(request),
    )
    db.commit()
    return RedirectResponse("/dashboard?ok=File+uploaded.", status_code=303)

@router.get("/dashboard/items/{item_id}/reveal", response_class=HTMLResponse)
def reveal_secret(
    item_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None or item.type != ITEM_SECRET:
        return RedirectResponse("/dashboard?error=Item+not+found.", status_code=303)
    text = item_service.owner_read_secret(
        db, item=item, actor_id=user.id, ip=deps.get_client_ip(request)
    )
    db.commit()
    return templates.TemplateResponse(
        request,
        "secret_view.html",
        {"current_user": user, "item": item, "secret_text": text},
    )

@router.get("/dashboard/items/{item_id}/download")
def download_file(
    item_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None or item.type != "file":
        return RedirectResponse("/dashboard?error=File+not+found.", status_code=303)
    data = item_service.owner_download_file(
        db, item=item, actor_id=user.id, ip=deps.get_client_ip(request)
    )
    db.commit()
    quoted = urllib.parse.quote(item.original_name)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quoted}"},
    )

@router.post("/dashboard/items/{item_id}/delete")
def delete_item(
    item_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None:
        return RedirectResponse("/dashboard?error=Item+not+found.", status_code=303)
    item_service.delete_item(db, item=item, actor_id=user.id, ip=deps.get_client_ip(request))
    db.commit()
    return RedirectResponse("/dashboard?ok=Item+deleted.", status_code=303)
