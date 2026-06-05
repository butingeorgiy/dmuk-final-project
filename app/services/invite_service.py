from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import generate_token
from app.models import Invite, utcnow

def create_invite(db: Session, user_id: int, ttl_hours: int) -> Invite:
    invite = Invite(
        user_id=user_id,
        token=generate_token(),
        expires_at=utcnow() + timedelta(hours=ttl_hours),
        is_used=False,
    )
    db.add(invite)
    db.flush()
    return invite

def get_by_token(db: Session, token: str) -> Invite | None:
    return db.scalar(select(Invite).where(Invite.token == token))

def is_valid(invite: Invite | None) -> bool:
    if invite is None:
        return False
    if invite.is_used:
        return False
    if invite.expires_at <= utcnow():
        return False
    return True

def mark_used(invite: Invite) -> None:
    invite.is_used = True
