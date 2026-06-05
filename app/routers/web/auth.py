from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app import deps
from app.core.security import create_session_token
from app.deps import _user_from_request
from app.models import User
from app.services import auth_service
from app.templating import templates

router = APIRouter(tags=["web"])

@router.get("/", include_in_schema=False)
def index(request: Request, db: Session = Depends(deps.get_db)):
    user = _user_from_request(request, db)
    return RedirectResponse("/dashboard" if user else "/login", status_code=303)

@router.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(request: Request, db: Session = Depends(deps.get_db)):
    if _user_from_request(request, db):
        return RedirectResponse("/dashboard", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"current_user": None})

@router.post("/login", include_in_schema=False)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    totp_code: str = Form(...),
    db: Session = Depends(deps.get_db),
):
    ip = deps.get_client_ip(request)
    try:
        user = auth_service.authenticate(
            db, email=email, password=password, totp_code=totp_code, ip=ip
        )
    except auth_service.AuthError as exc:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"current_user": None, "error": str(exc), "email": email},
            status_code=401,
        )
    response = RedirectResponse("/dashboard", status_code=303)
    deps.set_session_cookie(response, create_session_token(user.id))
    return response

@router.post("/logout", include_in_schema=False)
def logout(
    request: Request,
    db: Session = Depends(deps.get_db),
    user: User = Depends(deps.get_current_user_web),
):
    auth_service.logout(db, user=user, ip=deps.get_client_ip(request))
    response = RedirectResponse("/login?ok=You+have+been+signed+out.", status_code=303)
    deps.clear_session_cookie(response)
    return response
