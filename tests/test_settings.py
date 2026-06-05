from __future__ import annotations

from app import audit
from app.models import AuditLog, Invite, User

def test_default_invite_ttl(admin_client):
    resp = admin_client.get("/api/v1/admin/settings")
    assert resp.status_code == 200
    assert resp.json()["invite_ttl_hours"] == 8

def test_admin_updates_invite_ttl(admin_client, db):
    resp = admin_client.put("/api/v1/admin/settings", json={"invite_ttl_hours": 3})
    assert resp.status_code == 200
    assert resp.json()["invite_ttl_hours"] == 3
    assert admin_client.get("/api/v1/admin/settings").json()["invite_ttl_hours"] == 3
    db.expire_all()
    assert db.query(AuditLog).filter_by(action=audit.Action.SETTING_UPDATE).count() == 1

def test_invalid_ttl_rejected(admin_client):
    assert admin_client.put("/api/v1/admin/settings", json={"invite_ttl_hours": 0}).status_code == 422

def test_invite_ttl_affects_invite_expiry(admin_client, db):
    admin_client.put("/api/v1/admin/settings", json={"invite_ttl_hours": 2})
    admin_client.post(
        "/api/v1/admin/users", json={"full_name": "TTL User", "email": "ttl@example.com"}
    )
    db.expire_all()
    user = db.query(User).filter_by(email="ttl@example.com").one()
    invite = db.query(Invite).filter_by(user_id=user.id).one()
    delta_hours = (invite.expires_at - invite.created_at).total_seconds() / 3600
    assert abs(delta_hours - 2) < 0.05
