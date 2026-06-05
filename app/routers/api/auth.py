from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app import deps
from app.core.security import create_session_token
from app.models import User
from app.schemas import LoginRequest, MessageOut, UserOut
from app.services import auth_service

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

@router.post("/login", response_model=UserOut)
def login(
    payload: LoginRequest,
    response: Response,
    request: Request,
    db: Session = Depends(deps.get_db),
) -> UserOut:
    ip = deps.get_client_ip(request)
    try:
        user = auth_service.authenticate(
            db,
            email=payload.email,
            password=payload.password,
            totp_code=payload.totp_code,
            ip=ip,
        )
    except auth_service.AuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))

    deps.set_session_cookie(response, create_session_token(user.id))
    return UserOut.model_validate(user)

@router.post("/logout", response_model=MessageOut)
def logout(
    response: Response,
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user),
) -> MessageOut:
    auth_service.logout(db, user=user, ip=deps.get_client_ip(request))
    deps.clear_session_cookie(response)
    return MessageOut(detail="Logged out")

@router.get("/me", response_model=UserOut)
def me(user: User = Depends(deps.get_current_user)) -> UserOut:
    return UserOut.model_validate(user)
