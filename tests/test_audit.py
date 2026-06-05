from __future__ import annotations

from app import audit
from app.core import security
from app.models import AuditLog

def test_login_creates_audit_record_with_fields(client, user, db):
    client.post(
        "/api/v1/auth/login",
        json={
            "email": user["email"],
            "password": user["password"],
            "totp_code": security.current_totp(user["secret"]),
        },
    )
    db.expire_all()
    row = db.query(AuditLog).filter_by(action=audit.Action.LOGIN).one()
    assert row.user_id == user["id"]
    assert row.timestamp is not None
    assert row.ip is not None
    assert row.resource_type == audit.Resource.AUTH

def test_no_endpoint_to_modify_or_delete_audit(admin_client):
    assert admin_client.get("/api/v1/admin/audit").status_code == 200
    assert admin_client.delete("/api/v1/admin/audit").status_code == 405
    assert admin_client.post("/api/v1/admin/audit", json={}).status_code == 405
    assert admin_client.put("/api/v1/admin/audit", json={}).status_code == 405

def test_audit_metadata_is_recorded(user_client, db):
    user_client.post("/api/v1/items/secrets", json={"name": "meta-test", "content": "v"})
    db.expire_all()
    row = db.query(AuditLog).filter_by(action=audit.Action.SECRET_CREATE).one()
    assert row.extra_metadata is not None
    assert row.extra_metadata.get("name") == "meta-test"
