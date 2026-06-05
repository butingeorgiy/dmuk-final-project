from __future__ import annotations

import secrets
from datetime import timedelta

import jwt
import pyotp
from passlib.context import CryptContext

from app.config import get_settings
from app.models import utcnow

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str) -> str:
    return _pwd_context.hash(password)

def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash:
        return False
    try:
        return _pwd_context.verify(password, password_hash)
    except ValueError:
        return False

def generate_token() -> str:
    return secrets.token_urlsafe(32)

def generate_totp_secret() -> str:
    return pyotp.random_base32()

def totp_provisioning_uri(secret: str, account_email: str, issuer: str = "SecureShare") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_email, issuer_name=issuer)

def verify_totp(secret: str | None, code: str) -> bool:
    if not secret or not code:
        return False
    try:
        return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
    except Exception:
        return False

def current_totp(secret: str) -> str:
    return pyotp.TOTP(secret).now()

def create_session_token(user_id: int) -> str:
    settings = get_settings()
    now = utcnow()
    payload = {
        "sub": str(user_id),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=settings.session_ttl_hours)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)

def decode_session_token(token: str) -> int | None:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
        return int(payload["sub"])
    except Exception:
        return None
