from __future__ import annotations

import urllib.parse

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import deps
from app.models import ITEM_FILE, ITEM_SECRET, User
from app.schemas import ItemOut, MessageOut, SecretContentOut, SecretCreateRequest
from app.services import item_service

router = APIRouter(prefix="/api/v1/items", tags=["items"])

@router.get("", response_model=list[ItemOut])
def list_items(
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> list[ItemOut]:
    return [ItemOut.model_validate(i) for i in item_service.list_items(db, user.id)]

@router.post("/secrets", response_model=ItemOut, status_code=status.HTTP_201_CREATED)
def create_secret(
    payload: SecretCreateRequest,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> ItemOut:
    item = item_service.create_secret(
        db,
        owner_id=user.id,
        name=payload.name,
        plaintext=payload.content,
        ip=deps.get_client_ip(request),
    )
    db.commit()
    return ItemOut.model_validate(item)

@router.post("/files", response_model=ItemOut, status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> ItemOut:
    data = await file.read()
    item = item_service.store_file(
        db,
        owner_id=user.id,
        filename=file.filename or "file",
        data=data,
        ip=deps.get_client_ip(request),
    )
    db.commit()
    return ItemOut.model_validate(item)

@router.get("/{item_id}", response_model=ItemOut)
def get_item(
    item_id: int,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> ItemOut:
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")
    return ItemOut.model_validate(item)

@router.get("/{item_id}/content")
def get_content(
    item_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
):
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")

    ip = deps.get_client_ip(request)
    if item.type == ITEM_SECRET:
        text = item_service.owner_read_secret(db, item=item, actor_id=user.id, ip=ip)
        db.commit()
        return SecretContentOut(content=text)

    data = item_service.owner_download_file(db, item=item, actor_id=user.id, ip=ip)
    db.commit()
    filename = urllib.parse.quote(item.original_name)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}"},
    )

@router.delete("/{item_id}", response_model=MessageOut)
def delete_item(
    item_id: int,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> MessageOut:
    item = item_service.get_owned_item(db, item_id, user.id)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")
    item_service.delete_item(db, item=item, actor_id=user.id, ip=deps.get_client_ip(request))
    db.commit()
    return MessageOut(detail="Deleted")
