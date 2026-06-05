from __future__ import annotations

import jwt
import pyotp
from freezegun import freeze_time

from app.config import get_settings
from app.core import security

def test_password_hash_is_bcrypt_and_verifies():
    h = security.hash_password("Password123")
    assert h.startswith("$2")
    assert h != "Password123"
    assert security.verify_password("Password123", h)
    assert not security.verify_password("wrong", h)

def test_verify_password_handles_missing_hash():
    assert not security.verify_password("anything", None)

def test_generate_token_is_unique():
    assert security.generate_token() != security.generate_token()

def test_session_token_round_trip():
    token = security.create_session_token(42)
    assert security.decode_session_token(token) == 42

def test_session_token_invalid_returns_none():
    assert security.decode_session_token("not-a-token") is None

def test_session_token_expires():
    settings = get_settings()
    with freeze_time("2026-01-01 00:00:00"):
        token = security.create_session_token(7)
    with freeze_time("2026-01-02 00:00:00"):
        assert security.decode_session_token(token) is None

def test_session_token_wrong_secret_rejected():
    token = jwt.encode({"sub": "1", "exp": 9999999999}, "other-secret", algorithm="HS256")
    assert security.decode_session_token(token) is None

def test_totp_verification():
    secret = security.generate_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert security.verify_totp(secret, code)
    assert not security.verify_totp(secret, "000000")
    assert not security.verify_totp(None, code)
    assert not security.verify_totp(secret, "")
