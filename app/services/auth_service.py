from __future__ import annotations

from sqlalchemy.orm import Session

from app import audit
from app.core import security
from app.models import User
from app.services import user_service

class AuthError(Exception):
    pass

def authenticate(
    db: Session,
    *,
    email: str,
    password: str,
    totp_code: str,
    ip: str | None,
) -> User:
    email = (email or "").lower().strip()
    user = user_service.get_by_email(db, email)

    if user is None or not user.is_active or not security.verify_password(password, user.password_hash):
        audit.record(
            db,
            action=audit.Action.LOGIN_FAILED,
            user_id=user.id if user else None,
            ip=ip,
            resource_type=audit.Resource.AUTH,
            metadata={"email": email},
        )
        db.commit()
        raise AuthError("Invalid email or password.")

    if not security.verify_totp(user.totp_secret, totp_code):
        audit.record(
            db,
            action=audit.Action.TOTP_FAILED,
            user_id=user.id,
            ip=ip,
            resource_type=audit.Resource.AUTH,
            metadata={"email": email},
        )
        db.commit()
        raise AuthError("Invalid authentication code.")

    audit.record(
        db,
        action=audit.Action.LOGIN,
        user_id=user.id,
        ip=ip,
        resource_type=audit.Resource.AUTH,
    )
    db.commit()
    return user

def logout(db: Session, *, user: User, ip: str | None) -> None:
    audit.record(
        db,
        action=audit.Action.LOGOUT,
        user_id=user.id,
        ip=ip,
        resource_type=audit.Resource.AUTH,
    )
    db.commit()
