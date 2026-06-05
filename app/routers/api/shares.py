from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import deps
from app.models import User
from app.schemas import MessageOut, ShareCreateRequest, ShareOut
from app.services import item_service, share_service

router = APIRouter(prefix="/api/v1/shares", tags=["shares"])

@router.get("", response_model=list[ShareOut])
def list_shares(
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> list[ShareOut]:
    return [ShareOut.from_link(l) for l in share_service.list_links_for_owner(db, user.id)]

@router.post("", response_model=ShareOut, status_code=status.HTTP_201_CREATED)
def create_share(
    payload: ShareCreateRequest,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> ShareOut:
    item = item_service.get_owned_item(db, payload.item_id, user.id)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")
    try:
        link = share_service.create_share_link(
            db,
            item=item,
            expires_at=payload.expires_at,
            is_one_time=payload.is_one_time,
            password=payload.password,
            actor_id=user.id,
            ip=deps.get_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    db.commit()
    return ShareOut.from_link(link)

@router.post("/{link_id}/revoke", response_model=ShareOut)
def revoke_share(
    link_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> ShareOut:
    link = share_service.get_owned_link(db, link_id, user.id)
    if link is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share link not found")
    share_service.revoke_link(db, link=link, actor_id=user.id, ip=deps.get_client_ip(request))
    db.commit()
    return ShareOut.from_link(link)
