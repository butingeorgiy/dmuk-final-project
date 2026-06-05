from __future__ import annotations

from datetime import timezone

from freezegun import freeze_time

from app.models import utcnow
from tests.conftest import login, make_active_user

def _future_iso() -> str:
    from datetime import timedelta

    return (utcnow() + timedelta(days=1)).astimezone(timezone.utc).isoformat()

def test_regular_user_cannot_access_admin_endpoints(user_client):
    assert user_client.get("/api/v1/admin/users").status_code == 403
    assert user_client.get("/api/v1/admin/audit").status_code == 403
    assert user_client.get("/api/v1/admin/settings").status_code == 403

def test_admin_can_access_admin_endpoints(admin_client):
    assert admin_client.get("/api/v1/admin/users").status_code == 200
    assert admin_client.get("/api/v1/admin/audit").status_code == 200
    assert admin_client.get("/api/v1/admin/settings").status_code == 200

def test_user_cannot_access_other_users_items(client, db):
    a = make_active_user(db, email="owner-a@example.com")
    b = make_active_user(db, email="other-b@example.com")

    login(client, a)
    secret = client.post(
        "/api/v1/items/secrets", json={"name": "A secret", "content": "top"}
    ).json()
    file_item = client.post(
        "/api/v1/items/files", files={"file": ("a.txt", b"filedata", "text/plain")}
    ).json()
    link = client.post(
        "/api/v1/shares",
        json={"item_id": secret["id"], "expires_at": _future_iso(), "is_one_time": False},
    ).json()

    login(client, b)
    assert client.get("/api/v1/items").json() == []
    assert client.get(f"/api/v1/items/{secret['id']}").status_code == 404
    assert client.get(f"/api/v1/items/{secret['id']}/content").status_code == 404
    assert client.get(f"/api/v1/items/{file_item['id']}/content").status_code == 404
    assert client.delete(f"/api/v1/items/{secret['id']}").status_code == 404
    assert client.post(f"/api/v1/shares/{link['id']}/revoke").status_code == 404

def test_user_cannot_share_item_they_do_not_own(client, db):
    a = make_active_user(db, email="owner-c@example.com")
    b = make_active_user(db, email="other-d@example.com")

    login(client, a)
    item = client.post("/api/v1/items/secrets", json={"name": "s", "content": "x"}).json()

    login(client, b)
    resp = client.post(
        "/api/v1/shares",
        json={"item_id": item["id"], "expires_at": _future_iso(), "is_one_time": False},
    )
    assert resp.status_code == 404
