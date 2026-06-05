from __future__ import annotations

from freezegun import freeze_time

from app import audit
from app.core import security
from app.models import AuditLog, Invite, User

def _create_user(admin_client, email="invitee@example.com", name="Invited User"):
    return admin_client.post(
        "/api/v1/admin/users", json={"full_name": name, "email": email}
    )

def _latest_invite(db, email: str) -> Invite:
    db.expire_all()
    user = db.query(User).filter_by(email=email).one()
    return db.query(Invite).filter_by(user_id=user.id).one()

def test_admin_create_user_sends_invite_email(admin_client, db, mock_smtp):
    resp = _create_user(admin_client)
    assert resp.status_code == 201

    invite = _latest_invite(db, "invitee@example.com")
    assert len(mock_smtp) == 1
    assert mock_smtp[0]["to"] == "invitee@example.com"
    assert f"/activate/{invite.token}" in mock_smtp[0]["text"]
    assert db.query(AuditLog).filter_by(action=audit.Action.USER_CREATED).count() >= 1

def test_duplicate_email_conflict(admin_client):
    assert _create_user(admin_client).status_code == 201
    assert _create_user(admin_client).status_code == 409

def test_activation_single_screen_sets_password_and_2fa(client, admin_client, db):
    _create_user(admin_client)
    invite = _latest_invite(db, "invitee@example.com")

    page = client.get(f"/activate/{invite.token}")
    assert page.status_code == 200
    assert "Activate your account" in page.text

    db.expire_all()
    user = db.query(User).filter_by(email="invitee@example.com").one()
    secret = user.totp_secret
    assert secret

    code = security.current_totp(secret)
    resp = client.post(
        f"/activate/{invite.token}",
        data={"password": "NewPass123", "password_confirm": "NewPass123", "totp_code": code},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")

    db.expire_all()
    user = db.query(User).filter_by(email="invitee@example.com").one()
    invite = db.query(Invite).filter_by(id=invite.id).one()
    assert user.is_active is True
    assert invite.is_used is True
    assert security.verify_password("NewPass123", user.password_hash)
    assert db.query(AuditLog).filter_by(action=audit.Action.INVITE_ACTIVATED).count() == 1

def test_activation_wrong_code_does_not_activate(client, admin_client, db):
    _create_user(admin_client)
    invite = _latest_invite(db, "invitee@example.com")
    client.get(f"/activate/{invite.token}")

    resp = client.post(
        f"/activate/{invite.token}",
        data={"password": "NewPass123", "password_confirm": "NewPass123", "totp_code": "000000"},
        follow_redirects=False,
    )
    assert resp.status_code == 400
    db.expire_all()
    user = db.query(User).filter_by(email="invitee@example.com").one()
    assert user.is_active is False

def test_activation_password_mismatch(client, admin_client, db):
    _create_user(admin_client)
    invite = _latest_invite(db, "invitee@example.com")
    client.get(f"/activate/{invite.token}")
    db.expire_all()
    secret = db.query(User).filter_by(email="invitee@example.com").one().totp_secret

    resp = client.post(
        f"/activate/{invite.token}",
        data={
            "password": "NewPass123",
            "password_confirm": "Different123",
            "totp_code": security.current_totp(secret),
        },
        follow_redirects=False,
    )
    assert resp.status_code == 400
    assert "do not match" in resp.text

def test_used_invite_is_rejected(client, admin_client, db):
    _create_user(admin_client)
    invite = _latest_invite(db, "invitee@example.com")
    client.get(f"/activate/{invite.token}")
    db.expire_all()
    secret = db.query(User).filter_by(email="invitee@example.com").one().totp_secret
    client.post(
        f"/activate/{invite.token}",
        data={
            "password": "NewPass123",
            "password_confirm": "NewPass123",
            "totp_code": security.current_totp(secret),
        },
        follow_redirects=False,
    )
    again = client.get(f"/activate/{invite.token}")
    assert again.status_code == 410
    assert "unavailable" in again.text.lower()

def test_expired_invite_is_rejected(client, admin_client, db):
    _create_user(admin_client)
    invite = _latest_invite(db, "invitee@example.com")
    with freeze_time("2031-01-01"):
        page = client.get(f"/activate/{invite.token}")
    assert page.status_code == 410

def test_invalid_token_is_rejected(client):
    assert client.get("/activate/does-not-exist").status_code == 410
