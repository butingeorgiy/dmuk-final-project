from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.database import init_db
from app.deps import NotAuthenticatedWeb, NotAuthorizedWeb
from app.routers.api import admin as api_admin
from app.routers.api import auth as api_auth
from app.routers.api import items as api_items
from app.routers.api import public as api_public
from app.routers.api import shares as api_shares
from app.routers.web import activate as web_activate
from app.routers.web import admin as web_admin
from app.routers.web import auth as web_auth
from app.routers.web import dashboard as web_dashboard
from app.routers.web import share_public as web_share_public
from app.routers.web import shares as web_shares

DESCRIPTION = """
**SecureShare** — self-hosted secure sharing of files and text secrets.

Invite-only access, mandatory 2FA, server-side AES-256-GCM encryption,
secure share links with expiry / one-time / password options, and an
immutable audit log.
"""

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(
    title="SecureShare",
    description=DESCRIPTION,
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

@app.exception_handler(NotAuthenticatedWeb)
async def _not_authenticated(request: Request, exc: NotAuthenticatedWeb):
    return RedirectResponse("/login?error=Please+sign+in+to+continue.", status_code=303)

@app.exception_handler(NotAuthorizedWeb)
async def _not_authorized(request: Request, exc: NotAuthorizedWeb):
    return RedirectResponse(
        "/dashboard?error=Administrator+access+is+required.", status_code=303
    )

app.include_router(api_auth.router)
app.include_router(api_items.router)
app.include_router(api_shares.router)
app.include_router(api_public.router)
app.include_router(api_admin.router)

app.include_router(web_auth.router)
app.include_router(web_activate.router)
app.include_router(web_dashboard.router)
app.include_router(web_shares.router)
app.include_router(web_share_public.router)
app.include_router(web_admin.router)

@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok"}
