from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app import deps
from app.config import get_settings
from app.models import User, utcnow
from app.services import item_service, share_service
from app.templating import templates

router = APIRouter(tags=["web"], include_in_schema=False)

def _parse_expires(raw: str) -> datetime:
    value = datetime.fromisoformat(raw)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value

@router.get("/shares", response_class=HTMLResponse)
def shares_page(
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    items = item_service.list_items(db, user.id)
    links = share_service.list_links_for_owner(db, user.id)
    selected_raw = request.query_params.get("item_id")
    selected_item_id = int(selected_raw) if selected_raw and selected_raw.isdigit() else None
    return templates.TemplateResponse(
        request,
        "shares.html",
        {
            "current_user": user,
            "active_nav": "shares",
            "items": items,
            "links": links,
            "now": utcnow(),
            "base_url": get_settings().base_url,
            "selected_item_id": selected_item_id,
        },
    )

@router.post("/shares")
def create_share(
    request: Request,
    item_id: int = Form(...),
    expires_at: str = Form(...),
    is_one_time: str | None = Form(None),
    password: str | None = Form(None),
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None:
        return RedirectResponse("/shares?error=Item+not+found.", status_code=303)
    try:
        expires = _parse_expires(expires_at)
    except ValueError:
        return RedirectResponse("/shares?error=Invalid+expiry+date.", status_code=303)

    try:
        share_service.create_share_link(
            db,
            item=item,
            expires_at=expires,
            is_one_time=bool(is_one_time),
            password=(password or None),
            actor_id=user.id,
            ip=deps.get_client_ip(request),
        )
    except ValueError as exc:
        return RedirectResponse(f"/shares?error={exc}", status_code=303)
    db.commit()
    return RedirectResponse("/shares?ok=Share+link+created.", status_code=303)

@router.post("/shares/{link_id}/revoke")
def revoke_share(
    link_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    link = share_service.get_owned_link(db, link_id, user.id)
    if link is None:
        return RedirectResponse("/shares?error=Link+not+found.", status_code=303)
    share_service.revoke_link(db, link=link, actor_id=user.id, ip=deps.get_client_ip(request))
    db.commit()
    return RedirectResponse("/shares?ok=Share+link+revoked.", status_code=303)
