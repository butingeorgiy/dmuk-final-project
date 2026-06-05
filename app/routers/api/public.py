from __future__ import annotations

import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import deps
from app.models import ITEM_FILE
from app.schemas import PublicShareAccessRequest, PublicShareOut
from app.services import share_service

router = APIRouter(prefix="/api/v1/public/shares", tags=["public"])

@router.post("/{token}", response_model=PublicShareOut)
def access_share(
    token: str,
    payload: PublicShareAccessRequest,
    request: Request,
    db: Session = Depends(deps.get_db),
) -> PublicShareOut:
    ip = deps.get_client_ip(request)
    try:
        view = share_service.view_share(db, token=token, password=payload.password, ip=ip)
    except share_service.ShareNotAvailable:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="This link is no longer available")
    except share_service.ShareBadPassword:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Incorrect password")

    if view.status == "password":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="This link requires a password"
        )
    if view.status == "text":
        return PublicShareOut(type="secret", name=view.item.original_name, text=view.text)
    return PublicShareOut(type="file", name=view.item.original_name)

@router.get("/{token}/download")
def download_share(
    token: str,
    request: Request,
    password: str | None = None,
    db: Session = Depends(deps.get_db),
):
    ip = deps.get_client_ip(request)
    try:
        filename, data = share_service.download_share(db, token=token, password=password, ip=ip)
    except share_service.ShareNotAvailable:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="This link is no longer available")
    except share_service.ShareBadPassword:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Incorrect password")

    quoted = urllib.parse.quote(filename)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quoted}"},
    )
