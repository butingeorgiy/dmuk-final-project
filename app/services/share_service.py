from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app import audit
from app.core import crypto
from app.core.crypto import DecryptionError
from app.core.security import generate_token
from app.models import ITEM_FILE, Item, ShareLink, utcnow
from app.services import item_service

class ShareNotAvailable(Exception):
    pass

class SharePasswordRequired(Exception):
    pass

class ShareBadPassword(Exception):
    pass

@dataclass
class ShareView:
    status: str
    link: ShareLink
    item: Item
    text: str | None = None

def create_share_link(
    db: Session,
    *,
    item: Item,
    expires_at: datetime,
    is_one_time: bool,
    password: str | None,
    actor_id: int,
    ip: str | None,
) -> ShareLink:
    if expires_at <= utcnow():
        raise ValueError("Expiry must be in the future")

    wrapped_dek: bytes | None = None
    password_salt: bytes | None = None
    if password:
        dek = item_service.item_dek(item)
        password_salt, wrapped_dek = crypto.wrap_dek_with_password(dek, password)

    link = ShareLink(
        item_id=item.id,
        token=generate_token(),
        expires_at=expires_at,
        is_one_time=is_one_time,
        is_viewed=False,
        wrapped_dek=wrapped_dek,
        password_salt=password_salt,
        is_active=True,
    )
    db.add(link)
    db.flush()

    audit.record(
        db,
        action=audit.Action.SHARE_CREATE,
        user_id=actor_id,
        ip=ip,
        resource_type=audit.Resource.SHARE_LINK,
        resource_id=link.id,
        metadata={
            "item_id": item.id,
            "is_one_time": is_one_time,
            "has_password": bool(password),
            "expires_at": expires_at.isoformat(),
        },
    )
    return link

def list_links_for_owner(db: Session, owner_id: int) -> list[ShareLink]:
    return list(
        db.scalars(
            select(ShareLink)
            .join(Item, ShareLink.item_id == Item.id)
            .options(joinedload(ShareLink.item))
            .where(Item.owner_id == owner_id)
            .order_by(ShareLink.created_at.desc())
        )
    )

def get_by_token(db: Session, token: str) -> ShareLink | None:
    return db.scalar(select(ShareLink).where(ShareLink.token == token))

def get_owned_link(db: Session, link_id: int, owner_id: int) -> ShareLink | None:
    link = db.get(ShareLink, link_id)
    if link is None or link.item.owner_id != owner_id:
        return None
    return link

def revoke_link(db: Session, *, link: ShareLink, actor_id: int, ip: str | None) -> None:
    link.is_active = False
    db.flush()
    audit.record(
        db,
        action=audit.Action.SHARE_REVOKE,
        user_id=actor_id,
        ip=ip,
        resource_type=audit.Resource.SHARE_LINK,
        resource_id=link.id,
    )

def is_accessible(link: ShareLink | None) -> bool:
    if link is None or not link.is_active:
        return False
    if link.expires_at <= utcnow():
        return False
    if link.is_one_time and link.is_viewed:
        return False
    return True

def _dek_for_access(link: ShareLink, password: str | None) -> bytes:
    if link.requires_password:
        return crypto.unwrap_dek_with_password(link.wrapped_dek, link.password_salt, password or "")
    return item_service.item_dek(link.item)

def _register_view(db: Session, link: ShareLink, ip: str | None) -> None:
    if link.is_one_time:
        link.is_viewed = True
    audit.record(
        db,
        action=audit.Action.SHARE_ACCESS,
        user_id=None,
        ip=ip,
        resource_type=audit.Resource.SHARE_LINK,
        resource_id=link.id,
        metadata={"item_id": link.item_id, "type": link.item.type},
    )
    db.flush()

def _audit_invalid(db: Session, link: ShareLink | None, token: str, ip: str | None) -> None:
    audit.record(
        db,
        action=audit.Action.SHARE_INVALID_ACCESS,
        user_id=None,
        ip=ip,
        resource_type=audit.Resource.SHARE_LINK,
        resource_id=link.id if link else None,
        metadata={"token": token},
    )

def view_share(db: Session, *, token: str, password: str | None, ip: str | None) -> ShareView:
    link = get_by_token(db, token)
    if not is_accessible(link):
        _audit_invalid(db, link, token, ip)
        db.commit()
        raise ShareNotAvailable()

    assert link is not None
    item = link.item

    if link.requires_password and not password:
        return ShareView(status="password", link=link, item=item)

    try:
        dek = _dek_for_access(link, password)
    except DecryptionError:
        audit.record(
            db,
            action=audit.Action.SHARE_PASSWORD_FAILED,
            user_id=None,
            ip=ip,
            resource_type=audit.Resource.SHARE_LINK,
            resource_id=link.id,
        )
        db.commit()
        raise ShareBadPassword()

    if item.type == ITEM_FILE:
        return ShareView(status="file", link=link, item=item)

    text = crypto.decrypt(dek, item.nonce, item.ciphertext).decode("utf-8")
    _register_view(db, link, ip)
    db.commit()
    return ShareView(status="text", link=link, item=item, text=text)

def download_share(
    db: Session, *, token: str, password: str | None, ip: str | None
) -> tuple[str, bytes]:
    link = get_by_token(db, token)
    if not is_accessible(link):
        _audit_invalid(db, link, token, ip)
        db.commit()
        raise ShareNotAvailable()

    assert link is not None
    item = link.item
    if item.type != ITEM_FILE:
        raise ShareNotAvailable()

    try:
        dek = _dek_for_access(link, password)
    except DecryptionError:
        audit.record(
            db,
            action=audit.Action.SHARE_PASSWORD_FAILED,
            user_id=None,
            ip=ip,
            resource_type=audit.Resource.SHARE_LINK,
            resource_id=link.id,
        )
        db.commit()
        raise ShareBadPassword()

    from app.core import storage

    ciphertext = storage.read_ciphertext(item.stored_uuid)
    data = crypto.decrypt(dek, item.nonce, ciphertext)
    _register_view(db, link, ip)
    db.commit()
    return item.original_name, data
