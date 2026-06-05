from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.config import get_settings
from app.models import ShareLink

class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    totp_code: str = Field(..., description="6-digit TOTP code")

class MessageOut(BaseModel):
    detail: str

class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    full_name: str
    email: EmailStr
    role: str
    is_active: bool
    created_at: datetime

class SecretCreateRequest(BaseModel):
    name: str = Field(..., max_length=512)
    content: str

class ItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    type: str
    original_name: str
    size: int
    created_at: datetime

class SecretContentOut(BaseModel):
    content: str

class ShareCreateRequest(BaseModel):
    item_id: int
    expires_at: datetime
    is_one_time: bool = False
    password: str | None = None

class ShareOut(BaseModel):
    id: int
    item_id: int
    token: str
    url: str
    expires_at: datetime
    is_one_time: bool
    is_viewed: bool
    requires_password: bool
    is_active: bool
    created_at: datetime

    @classmethod
    def from_link(cls, link: ShareLink) -> "ShareOut":
        base = get_settings().base_url
        return cls(
            id=link.id,
            item_id=link.item_id,
            token=link.token,
            url=f"{base}/s/{link.token}",
            expires_at=link.expires_at,
            is_one_time=link.is_one_time,
            is_viewed=link.is_viewed,
            requires_password=link.requires_password,
            is_active=link.is_active,
            created_at=link.created_at,
        )

class AdminUserCreateRequest(BaseModel):
    full_name: str = Field(..., max_length=255)
    email: EmailStr

class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    user_id: int | None
    ip: str | None
    action: str
    resource_type: str | None
    resource_id: str | None
    metadata: dict | None = Field(default=None, validation_alias="extra_metadata")

class AuditPageOut(BaseModel):
    items: list[AuditOut]
    total: int
    page: int
    page_size: int
    pages: int

class AuditOptionsOut(BaseModel):
    actions: list[str]
    resource_types: list[str]

class SettingsOut(BaseModel):
    invite_ttl_hours: int

class SettingsUpdateRequest(BaseModel):
    invite_ttl_hours: int = Field(..., ge=1, le=720)

class PublicShareAccessRequest(BaseModel):
    password: str | None = None

class PublicShareOut(BaseModel):
    type: str
    name: str
    text: str | None = None
