from __future__ import annotations

import urllib.parse

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app import audit, deps
from app.core.email import EmailError
from app.models import User
from app.services import audit_service, settings_service, user_service
from app.templating import templates

router = APIRouter(tags=["web"], include_in_schema=False)

_AUDIT_FILTER_KEYS = (
    "time_from", "time_to", "user_id", "anonymous", "ip", "action", "resource_type",
    "resource_id", "details",
)

def _redirect(message: str, *, ok: bool) -> RedirectResponse:
    key = "ok" if ok else "error"
    return RedirectResponse(f"/admin?{key}={urllib.parse.quote(message)}", status_code=303)

@router.get("/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin_web),
):
    users = user_service.list_users(db)
    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "current_user": admin,
            "active_nav": "admin",
            "users": users,
            "invite_ttl_hours": settings_service.get_invite_ttl_hours(db),
        },
    )

@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit(
    request: Request,
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin_web),
):
    params = request.query_params
    filters = audit_service.filters_from_mapping(params)
    result = audit_service.query_audit(
        db, filters=filters, page=params.get("page"), page_size=params.get("page_size")
    )

    active = {k: params.get(k) for k in _AUDIT_FILTER_KEYS if params.get(k)}
    active["page_size"] = result.page_size

    def page_url(n: int) -> str:
        return "/admin/audit?" + urllib.parse.urlencode({**active, "page": n})

    return templates.TemplateResponse(
        request,
        "admin_audit.html",
        {
            "current_user": admin,
            "active_nav": "admin",
            "rows": result.items,
            "total": result.total,
            "page": result.page,
            "pages": result.pages,
            "page_size": result.page_size,
            "showing_from": result.showing_from,
            "showing_to": result.showing_to,
            "actions": audit_service.available_actions(db),
            "resource_types": audit_service.available_resource_types(db),
            "allowed_page_sizes": audit_service.ALLOWED_PAGE_SIZES,
            "fv": {k: (params.get(k) or "") for k in _AUDIT_FILTER_KEYS},
            "first_url": page_url(1),
            "prev_url": page_url(result.page - 1) if result.page > 1 else None,
            "next_url": page_url(result.page + 1) if result.page < result.pages else None,
            "last_url": page_url(result.pages),
            "reset_url": "/admin/audit",
        },
    )

@router.post("/admin/users")
def create_user(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin_web),
):
    try:
        user_service.create_user_with_invite(
            db,
            full_name=full_name,
            email=email,
            actor_id=admin.id,
            ip=deps.get_client_ip(request),
        )
    except user_service.UserExistsError as exc:
        db.rollback()
        return _redirect(str(exc), ok=False)
    except ValueError as exc:
        db.rollback()
        return _redirect(str(exc), ok=False)
    except EmailError:
        db.rollback()
        return _redirect("User not created: invite email could not be sent.", ok=False)
    db.commit()
    return _redirect(f"User created. Invite sent to {email}.", ok=True)

@router.post("/admin/users/{user_id}/delete")
def delete_user(
    user_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin_web),
):
    try:
        user_service.delete_user(
            db, user_id=user_id, actor_id=admin.id, ip=deps.get_client_ip(request)
        )
    except user_service.UserDeletionError as exc:
        db.rollback()
        return _redirect(str(exc), ok=False)
    db.commit()
    return _redirect("User deleted.", ok=True)

@router.post("/admin/settings")
def update_settings(
    request: Request,
    invite_ttl_hours: int = Form(...),
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin_web),
):
    try:
        settings_service.set_invite_ttl_hours(db, invite_ttl_hours)
    except ValueError as exc:
        db.rollback()
        return _redirect(str(exc), ok=False)
    audit.record(
        db,
        action=audit.Action.SETTING_UPDATE,
        user_id=admin.id,
        ip=deps.get_client_ip(request),
        resource_type=audit.Resource.SETTING,
        resource_id=settings_service.KEY_INVITE_TTL_HOURS,
        metadata={"invite_ttl_hours": invite_ttl_hours},
    )
    db.commit()
    return _redirect("Settings saved.", ok=True)
