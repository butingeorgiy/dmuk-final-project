from __future__ import annotations

from app import audit
from app.core import security
from app.models import AuditLog
from tests.conftest import login, make_active_user

def _audit_count(db, action: str) -> int:
    db.expire_all()
    return db.query(AuditLog).filter_by(action=action).count()

def test_login_success_with_password_and_totp(client, user, db):
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "email": user["email"],
            "password": user["password"],
            "totp_code": security.current_totp(user["secret"]),
        },
    )
    assert resp.status_code == 200
    assert resp.json()["email"] == user["email"]
    assert _audit_count(db, audit.Action.LOGIN) == 1

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == user["email"]

def test_login_wrong_password_rejected_and_audited(client, user, db):
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": user["email"], "password": "WRONG", "totp_code": "123456"},
    )
    assert resp.status_code == 401
    assert _audit_count(db, audit.Action.LOGIN_FAILED) == 1
    assert _audit_count(db, audit.Action.LOGIN) == 0

def test_login_wrong_totp_rejected_and_audited(client, user, db):
    cur = security.current_totp(user["secret"])
    bad = "111111" if cur != "111111" else "222222"
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": user["email"], "password": user["password"], "totp_code": bad},
    )
    assert resp.status_code == 401
    assert _audit_count(db, audit.Action.TOTP_FAILED) == 1
    assert _audit_count(db, audit.Action.LOGIN) == 0

def test_inactive_user_cannot_login(client, db):
    secret = security.generate_totp_secret()
    from app.models import User

    u = User(
        full_name="Pending",
        email="pending@example.com",
        password_hash=security.hash_password("Password123"),
        totp_secret=secret,
        is_active=False,
    )
    db.add(u)
    db.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "email": "pending@example.com",
            "password": "Password123",
            "totp_code": security.current_totp(secret),
        },
    )
    assert resp.status_code == 401

def test_protected_endpoint_requires_session(client):
    assert client.get("/api/v1/items").status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401

def test_logout_invalidates_session(user_client, db):
    assert user_client.get("/api/v1/auth/me").status_code == 200
    resp = user_client.post("/api/v1/auth/logout")
    assert resp.status_code == 200
    assert _audit_count(db, audit.Action.LOGOUT) == 1
    assert user_client.get("/api/v1/auth/me").status_code == 401
