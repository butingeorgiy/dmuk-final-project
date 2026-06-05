from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Setting

KEY_INVITE_TTL_HOURS = "invite_ttl_hours"

def get_value(db: Session, key: str) -> str | None:
    return db.scalar(select(Setting.value).where(Setting.key == key))

def set_value(db: Session, key: str, value: str) -> None:
    setting = db.scalar(select(Setting).where(Setting.key == key))
    if setting is None:
        setting = Setting(key=key, value=value)
        db.add(setting)
    else:
        setting.value = value
    db.flush()

def ensure_defaults(db: Session) -> None:
    if get_value(db, KEY_INVITE_TTL_HOURS) is None:
        set_value(db, KEY_INVITE_TTL_HOURS, str(get_settings().default_invite_ttl_hours))

def get_invite_ttl_hours(db: Session) -> int:
    raw = get_value(db, KEY_INVITE_TTL_HOURS)
    if raw is None:
        return get_settings().default_invite_ttl_hours
    try:
        return int(raw)
    except ValueError:
        return get_settings().default_invite_ttl_hours

def set_invite_ttl_hours(db: Session, hours: int) -> None:
    if hours < 1:
        raise ValueError("Invite TTL must be at least 1 hour")
    set_value(db, KEY_INVITE_TTL_HOURS, str(hours))
