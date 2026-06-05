from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import AuditLog

class Action:
    LOGIN = "login"
    LOGOUT = "logout"
    LOGIN_FAILED = "login_failed"
    TOTP_FAILED = "totp_failed"
    INVITE_ACTIVATED = "invite_activated"
    USER_CREATED = "user_created"
    USER_DELETED = "user_deleted"
    FILE_UPLOAD = "file_upload"
    SECRET_CREATE = "secret_create"
    ITEM_DOWNLOAD = "item_download"
    ITEM_VIEW = "item_view"
    ITEM_DELETE = "item_delete"
    SHARE_CREATE = "share_create"
    SHARE_REVOKE = "share_revoke"
    SHARE_ACCESS = "share_access"
    SHARE_INVALID_ACCESS = "share_invalid_access"
    SHARE_PASSWORD_FAILED = "share_password_failed"
    SETTING_UPDATE = "setting_update"

class Resource:
    USER = "user"
    FILE = "file"
    SECRET = "secret"
    ITEM = "item"
    SHARE_LINK = "share_link"
    INVITE = "invite"
    SETTING = "setting"
    AUTH = "auth"

def record(
    db: Session,
    *,
    action: str,
    user_id: int | None = None,
    ip: str | None = None,
    resource_type: str | None = None,
    resource_id: str | int | None = None,
    metadata: dict | None = None,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        ip=ip,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        extra_metadata=metadata,
    )
    db.add(entry)
    db.flush()
    return entry
