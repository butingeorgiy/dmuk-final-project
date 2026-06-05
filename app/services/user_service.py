from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.core import email as email_core
from app.core import security, storage
from app.models import ITEM_FILE, ROLE_USER, Invite, Item, User
from app.services import invite_service, settings_service

class UserExistsError(Exception):
    pass

class ActivationError(Exception):
    pass

class UserDeletionError(Exception):
    pass

def get_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.lower().strip()))

def get_by_id(db: Session, user_id: int) -> User | None:
    return db.get(User, user_id)

def list_users(db: Session) -> list[User]:
    return list(db.scalars(select(User).order_by(User.created_at.asc(), User.id.asc())))

def create_user_with_invite(
    db: Session,
    *,
    full_name: str,
    email: str,
    actor_id: int,
    ip: str | None,
) -> tuple[User, Invite, str]:
    email = email.lower().strip()
    full_name = full_name.strip()
    if not full_name:
        raise ValueError("Full name is required")
    if not email:
        raise ValueError("Email is required")
    if get_by_email(db, email) is not None:
        raise UserExistsError(f"A user with email {email} already exists")

    user = User(full_name=full_name, email=email, role=ROLE_USER, is_active=False)
    db.add(user)
    db.flush()

    ttl_hours = settings_service.get_invite_ttl_hours(db)
    invite = invite_service.create_invite(db, user.id, ttl_hours)

    activation_url = f"{get_settings().base_url}/activate/{invite.token}"
    email_core.send_invite_email(email, full_name, activation_url, ttl_hours)

    audit.record(
        db,
        action=audit.Action.USER_CREATED,
        user_id=actor_id,
        ip=ip,
        resource_type=audit.Resource.USER,
        resource_id=user.id,
        metadata={"email": email, "full_name": full_name},
    )
    return user, invite, activation_url

def prepare_activation(db: Session, token: str) -> tuple[Invite, User, str, str]:
    invite = invite_service.get_by_token(db, token)
    if not invite_service.is_valid(invite):
        raise ActivationError("This invitation link is invalid, expired or already used.")
    user = invite.user
    if not user.totp_secret:
        user.totp_secret = security.generate_totp_secret()
        db.flush()
    uri = security.totp_provisioning_uri(user.totp_secret, user.email)
    return invite, user, user.totp_secret, uri

def complete_activation(
    db: Session,
    *,
    token: str,
    password: str,
    totp_code: str,
    ip: str | None,
) -> User:
    invite = invite_service.get_by_token(db, token)
    if not invite_service.is_valid(invite):
        raise ActivationError("This invitation link is invalid, expired or already used.")
    user = invite.user

    if not password or len(password) < 8:
        raise ActivationError("Password must be at least 8 characters long.")
    if not user.totp_secret or not security.verify_totp(user.totp_secret, totp_code):
        raise ActivationError("The authentication code is incorrect. Please try again.")

    user.password_hash = security.hash_password(password)
    user.is_active = True
    invite_service.mark_used(invite)

    audit.record(
        db,
        action=audit.Action.INVITE_ACTIVATED,
        user_id=user.id,
        ip=ip,
        resource_type=audit.Resource.USER,
        resource_id=user.id,
        metadata={"email": user.email},
    )
    return user

def delete_user(db: Session, *, user_id: int, actor_id: int, ip: str | None) -> None:
    user = get_by_id(db, user_id)
    if user is None:
        raise UserDeletionError("User not found")
    if user.id == actor_id:
        raise UserDeletionError("You cannot delete your own account")

    stored_uuids = list(
        db.scalars(
            select(Item.stored_uuid).where(
                Item.owner_id == user.id,
                Item.type == ITEM_FILE,
                Item.stored_uuid.isnot(None),
            )
        )
    )

    audit.record(
        db,
        action=audit.Action.USER_DELETED,
        user_id=actor_id,
        ip=ip,
        resource_type=audit.Resource.USER,
        resource_id=user.id,
        metadata={"email": user.email, "full_name": user.full_name},
    )

    db.delete(user)
    db.flush()

    for stored_uuid in stored_uuids:
        if stored_uuid:
            storage.delete_ciphertext(stored_uuid)
