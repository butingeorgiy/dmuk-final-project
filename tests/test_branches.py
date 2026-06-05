from __future__ import annotations

import base64
from datetime import timedelta, timezone

import pytest
from starlette.requests import Request

from app import deps
from app.config import get_settings
from app.core import security, storage
from app.core.email import EmailError
from app.models import Setting, utcnow
from app.services import item_service, settings_service, user_service
from tests.conftest import login, make_active_user

def _future_iso() -> str:
    return (utcnow() + timedelta(days=1)).astimezone(timezone.utc).isoformat()

def test_master_key_wrong_length_raises():
    bad = get_settings().model_copy(
        update={"master_key": base64.b64encode(b"0" * 16).decode()}
    )
    with pytest.raises(ValueError):
        _ = bad.master_key_bytes

def test_verify_password_malformed_hash():
    assert security.verify_password("x", "not-a-bcrypt-hash") is False

def test_verify_totp_malformed_secret():
    assert security.verify_totp("not!valid!base32!!", "123456") is False

def test_qr_print_ansi(capsys):
    from app.core import qr

    qr.print_ansi("otpauth://totp/x?secret=ABCDEFGHIJKLMNOP")
    assert capsys.readouterr().out.strip() != ""

def test_storage_delete_missing_is_noop():
    storage.delete_ciphertext("does-not-exist-uuid")

def _request(headers=None, client=("9.9.9.9", 1234)):
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or [])]
    scope = {"type": "http", "headers": raw}
    if client is not None:
        scope["client"] = client
    return Request(scope)

def test_client_ip_forwarded():
    r = _request(headers=[("x-forwarded-for", "1.2.3.4, 5.6.7.8")])
    assert deps.get_client_ip(r) == "1.2.3.4"

def test_client_ip_direct():
    assert deps.get_client_ip(_request()) == "9.9.9.9"

def test_client_ip_unknown():
    assert deps.get_client_ip(_request(client=None)) == "unknown"

def test_invalid_session_cookie_rejected(client):
    client.cookies.set("session", "garbage-token")
    try:
        assert client.get("/api/v1/auth/me").status_code == 401
    finally:
        client.cookies.clear()

def test_session_for_missing_user_rejected(client):
    client.cookies.set("session", security.create_session_token(999999))
    try:
        assert client.get("/api/v1/auth/me").status_code == 401
    finally:
        client.cookies.clear()

def test_settings_default_when_missing(db):
    db.query(Setting).delete()
    db.commit()
    assert settings_service.get_invite_ttl_hours(db) == get_settings().default_invite_ttl_hours

def test_settings_int_parse_fallback(db):
    settings_service.set_value(db, settings_service.KEY_INVITE_TTL_HOURS, "not-an-int")
    db.commit()
    assert settings_service.get_invite_ttl_hours(db) == get_settings().default_invite_ttl_hours

def test_settings_set_below_minimum_raises(db):
    with pytest.raises(ValueError):
        settings_service.set_invite_ttl_hours(db, 0)

def test_item_service_get_item_and_read_plaintext(db):
    u = make_active_user(db, email="iu@example.com")
    sec = item_service.create_secret(db, owner_id=u["id"], name="n", plaintext="hello", ip=None)
    f = item_service.store_file(db, owner_id=u["id"], filename="f.bin", data=b"bytes", ip=None)
    db.commit()
    assert item_service.get_item(db, sec.id).id == sec.id
    assert item_service.read_plaintext(f) == b"bytes"
    assert item_service.read_plaintext(sec) == b"hello"

def test_create_user_empty_name(db):
    with pytest.raises(ValueError):
        user_service.create_user_with_invite(
            db, full_name="   ", email="a@example.com", actor_id=1, ip=None
        )

def test_create_user_empty_email(db):
    with pytest.raises(ValueError):
        user_service.create_user_with_invite(
            db, full_name="Name", email="   ", actor_id=1, ip=None
        )

def test_complete_activation_invalid_token(db):
    with pytest.raises(user_service.ActivationError):
        user_service.complete_activation(
            db, token="nope", password="Password123", totp_code="123456", ip=None
        )

def test_complete_activation_short_password(db):
    user, invite, _url = user_service.create_user_with_invite(
        db, full_name="Short PW", email="shortpw@example.com", actor_id=1, ip=None
    )
    db.commit()
    user_service.prepare_activation(db, invite.token)
    db.commit()
    with pytest.raises(user_service.ActivationError):
        user_service.complete_activation(
            db, token=invite.token, password="short", totp_code="123456", ip=None
        )

def test_delete_user_not_found(db):
    with pytest.raises(user_service.UserDeletionError):
        user_service.delete_user(db, user_id=999999, actor_id=1, ip=None)

def test_api_get_item_by_id(user_client):
    item = user_client.post("/api/v1/items/secrets", json={"name": "n", "content": "c"}).json()
    r = user_client.get(f"/api/v1/items/{item['id']}")
    assert r.status_code == 200 and r.json()["id"] == item["id"]

def test_api_list_shares(user_client):
    item = user_client.post("/api/v1/items/secrets", json={"name": "n", "content": "c"}).json()
    user_client.post("/api/v1/shares", json={"item_id": item["id"], "expires_at": _future_iso()})
    r = user_client.get("/api/v1/shares")
    assert r.status_code == 200 and len(r.json()) == 1

def test_api_admin_create_user_value_error(admin_client):
    r = admin_client.post("/api/v1/admin/users", json={"full_name": "   ", "email": "x@example.com"})
    assert r.status_code == 400

def test_api_admin_create_user_email_error(admin_client, monkeypatch):
    def _boom(*a, **k):
        raise EmailError("smtp down")

    monkeypatch.setattr("app.core.email.send_message", _boom)
    r = admin_client.post("/api/v1/admin/users", json={"full_name": "N", "email": "eerr@example.com"})
    assert r.status_code == 502

def test_download_text_link_returns_404(client, db):
    creds = make_active_user(db, email="td@example.com")
    login(client, creds)
    item = client.post("/api/v1/items/secrets", json={"name": "s", "content": "x"}).json()
    token = client.post(
        "/api/v1/shares", json={"item_id": item["id"], "expires_at": _future_iso()}
    ).json()["token"]
    client.cookies.clear()
    assert client.get(f"/api/v1/public/shares/{token}/download").status_code == 404
