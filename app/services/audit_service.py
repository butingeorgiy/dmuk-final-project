from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import Text, cast, desc, func, select
from sqlalchemy.orm import Session

from app.audit import Action, Resource
from app.models import AuditLog

ALLOWED_PAGE_SIZES = (20, 50, 100)
DEFAULT_PAGE_SIZE = 20

@dataclass
class AuditFilters:
    time_from: datetime | None = None
    time_to: datetime | None = None
    user_id: int | None = None
    anonymous: bool = False
    ip: str | None = None
    action: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    details: str | None = None

@dataclass
class AuditPage:
    items: list[AuditLog]
    total: int
    page: int
    page_size: int
    pages: int
    showing_from: int
    showing_to: int

def _clean(value) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value or None

def parse_datetime(value) -> datetime | None:
    if isinstance(value, datetime):
        dt = value
    else:
        value = _clean(value)
        if value is None:
            return None
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt

def safe_int(value, default: int | None = None) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

def clamp_page_size(value) -> int:
    n = safe_int(value, DEFAULT_PAGE_SIZE)
    return n if n in ALLOWED_PAGE_SIZES else DEFAULT_PAGE_SIZE

def clamp_page(value) -> int:
    n = safe_int(value, 1)
    return n if (n is not None and n >= 1) else 1

_TRUE = {"1", "true", "on", "yes"}

def filters_from_mapping(params) -> AuditFilters:
    anonymous = str(params.get("anonymous", "")).lower() in _TRUE
    return AuditFilters(
        time_from=parse_datetime(params.get("time_from")),
        time_to=parse_datetime(params.get("time_to")),
        user_id=None if anonymous else safe_int(_clean(params.get("user_id"))),
        anonymous=anonymous,
        ip=_clean(params.get("ip")),
        action=_clean(params.get("action")),
        resource_type=_clean(params.get("resource_type")),
        resource_id=_clean(params.get("resource_id")),
        details=_clean(params.get("details")),
    )

def _conditions(f: AuditFilters) -> list:
    conds: list = []
    if f.time_from is not None:
        conds.append(AuditLog.timestamp >= f.time_from)
    if f.time_to is not None:
        conds.append(AuditLog.timestamp <= f.time_to)
    if f.anonymous:
        conds.append(AuditLog.user_id.is_(None))
    elif f.user_id is not None:
        conds.append(AuditLog.user_id == f.user_id)
    if f.ip:
        conds.append(AuditLog.ip.ilike(f"%{f.ip}%"))
    if f.action:
        conds.append(AuditLog.action == f.action)
    if f.resource_type:
        conds.append(AuditLog.resource_type == f.resource_type)
    if f.resource_id:
        conds.append(AuditLog.resource_id == f.resource_id)
    if f.details:
        conds.append(cast(AuditLog.extra_metadata, Text).ilike(f"%{f.details}%"))
    return conds

def query_audit(db: Session, *, filters: AuditFilters, page, page_size) -> AuditPage:
    page_size = clamp_page_size(page_size)
    conds = _conditions(filters)

    total = db.scalar(select(func.count()).select_from(AuditLog).where(*conds)) or 0
    pages = max(1, (total + page_size - 1) // page_size)

    page = clamp_page(page)
    if page > pages:
        page = pages
    offset = (page - 1) * page_size

    items = list(
        db.scalars(
            select(AuditLog)
            .where(*conds)
            .order_by(desc(AuditLog.timestamp), desc(AuditLog.id))
            .limit(page_size)
            .offset(offset)
        )
    )

    showing_from = offset + 1 if total else 0
    showing_to = min(offset + page_size, total)
    return AuditPage(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
        showing_from=showing_from,
        showing_to=showing_to,
    )

def _enum_values(cls) -> set[str]:
    return {v for k, v in vars(cls).items() if not k.startswith("_") and isinstance(v, str)}

def available_actions(db: Session) -> list[str]:
    present = {a for a in db.scalars(select(AuditLog.action).distinct()) if a}
    return sorted(_enum_values(Action) | present)

def available_resource_types(db: Session) -> list[str]:
    present = {r for r in db.scalars(select(AuditLog.resource_type).distinct()) if r}
    return sorted(_enum_values(Resource) | present)
