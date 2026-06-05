from __future__ import annotations

from datetime import timedelta, timezone

import pytest

from app import audit
from app.core import storage
from app.models import AuditLog, Item, ShareLink, User, utcnow
from tests.conftest import login, make_active_user

def _future() -> str:
    return (utcnow() + timedelta(days=1)).astimezone(timezone.utc).isoformat()

def test_deleting_user_cascades_content_but_keeps_audit(client, db, admin):
    victim = make_active_user(db, email="victim@example.com")
    login(client, victim)
    file_id = client.post(
        "/api/v1/items/files", files={"file": ("v.bin", b"data", "application/octet-stream")}
    ).json()["id"]
    client.post("/api/v1/items/secrets", json={"name": "s", "content": "x"})
    item = client.post("/api/v1/items/secrets", json={"name": "s2", "content": "y"}).json()
    client.post(
        "/api/v1/shares",
        json={"item_id": item["id"], "expires_at": _future(), "is_one_time": False},
    )

    stored_uuid = db.get(Item, file_id).stored_uuid
    audit_before = db.query(AuditLog).count()
    victim_audit_rows = db.query(AuditLog).filter_by(user_id=victim["id"]).count()
    assert victim_audit_rows > 0

    login(client, admin)
    resp = client.delete(f"/api/v1/admin/users/{victim['id']}")
    assert resp.status_code == 200

    db.expire_all()
    assert db.get(User, victim["id"]) is None
    assert db.query(Item).filter_by(owner_id=victim["id"]).count() == 0
    assert (
        db.query(ShareLink).join(Item, ShareLink.item_id == Item.id)
        .filter(Item.owner_id == victim["id"]).count() == 0
    )
    with pytest.raises(FileNotFoundError):
        storage.read_ciphertext(stored_uuid)

    assert db.query(AuditLog).count() >= audit_before
    assert db.query(AuditLog).filter_by(user_id=victim["id"]).count() == victim_audit_rows
    assert db.query(AuditLog).filter_by(action=audit.Action.USER_DELETED).count() == 1

def test_cannot_delete_own_admin_account(admin_client, admin):
    resp = admin_client.delete(f"/api/v1/admin/users/{admin['id']}")
    assert resp.status_code == 400
