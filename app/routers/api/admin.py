from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app import deps
from app.core.email import EmailError
from app.models import User
from app.schemas import (
    AdminUserCreateRequest,
    AuditOptionsOut,
    AuditOut,
    AuditPageOut,
    MessageOut,
    SettingsOut,
    SettingsUpdateRequest,
    UserOut,
)
from app.services import audit_service, settings_service, user_service

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
) -> list[UserOut]:
    return [UserOut.model_validate(u) for u in user_service.list_users(db)]

@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: AdminUserCreateRequest,
    request: Request,
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
) -> UserOut:
    try:
        user, _invite, _url = user_service.create_user_with_invite(
            db,
            full_name=payload.full_name,
            email=payload.email,
            actor_id=admin.id,
            ip=deps.get_client_ip(request),
        )
    except user_service.UserExistsError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except EmailError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"User not created: invite email could not be sent ({exc})",
        )
    db.commit()
    return UserOut.model_validate(user)

@router.delete("/users/{user_id}", response_model=MessageOut)
def delete_user(
    user_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
) -> MessageOut:
    try:
        user_service.delete_user(
            db, user_id=user_id, actor_id=admin.id, ip=deps.get_client_ip(request)
        )
    except user_service.UserDeletionError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    db.commit()
    return MessageOut(detail="User deleted")

@router.get("/audit", response_model=AuditPageOut)
def read_audit(
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
    page: int = Query(1, description="1-based page number; values < 1 fall back to 1"),
    page_size: int = Query(
        audit_service.DEFAULT_PAGE_SIZE,
        description="Allowed: 20, 50, 100; anything else falls back to 20",
    ),
    time_from: str | None = Query(None, description="UTC lower bound (ISO/datetime-local)"),
    time_to: str | None = Query(None, description="UTC upper bound (ISO/datetime-local)"),
    user_id: int | None = Query(None),
    anonymous: bool = Query(False, description="Match anonymous/system entries (null user_id)"),
    ip: str | None = Query(None, description="Substring match"),
    action: str | None = Query(None),
    resource_type: str | None = Query(None),
    resource_id: str | None = Query(None),
    details: str | None = Query(None, description="Substring match against serialized details"),
) -> AuditPageOut:
    filters = audit_service.filters_from_mapping(
        {
            "time_from": time_from,
            "time_to": time_to,
            "user_id": user_id,
            "anonymous": anonymous,
            "ip": ip,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
        }
    )
    result = audit_service.query_audit(db, filters=filters, page=page, page_size=page_size)
    return AuditPageOut(
        items=[AuditOut.model_validate(r) for r in result.items],
        total=result.total,
        page=result.page,
        page_size=result.page_size,
        pages=result.pages,
    )

@router.get("/audit/options", response_model=AuditOptionsOut)
def audit_options(
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
) -> AuditOptionsOut:
    return AuditOptionsOut(
        actions=audit_service.available_actions(db),
        resource_types=audit_service.available_resource_types(db),
    )

@router.get("/settings", response_model=SettingsOut)
def get_settings_(
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
) -> SettingsOut:
    return SettingsOut(invite_ttl_hours=settings_service.get_invite_ttl_hours(db))

@router.put("/settings", response_model=SettingsOut)
def update_settings(
    payload: SettingsUpdateRequest,
    request: Request,
    db: Session = Depends(deps.get_db),
    admin: User = Depends(deps.get_current_admin),
) -> SettingsOut:
    from app import audit

    settings_service.set_invite_ttl_hours(db, payload.invite_ttl_hours)
    audit.record(
        db,
        action=audit.Action.SETTING_UPDATE,
        user_id=admin.id,
        ip=deps.get_client_ip(request),
        resource_type=audit.Resource.SETTING,
        resource_id=settings_service.KEY_INVITE_TTL_HOURS,
        metadata={"invite_ttl_hours": payload.invite_ttl_hours},
    )
    db.commit()
    return SettingsOut(invite_ttl_hours=payload.invite_ttl_hours)
