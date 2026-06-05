from __future__ import annotations

from datetime import timedelta, timezone

from freezegun import freeze_time

from app import audit
from app.models import AuditLog, utcnow
from tests.conftest import login, make_active_user

def _future(hours: int = 24) -> str:
    return (utcnow() + timedelta(hours=hours)).astimezone(timezone.utc).isoformat()

def _create_secret(client, content: str):
    return client.post("/api/v1/items/secrets", json={"name": "secret", "content": content}).json()

def _create_file(client, data: bytes, name: str = "f.bin"):
    return client.post(
        "/api/v1/items/files", files={"file": (name, data, "application/octet-stream")}
    ).json()

def _create_link(client, item_id: int, **overrides):
    payload = {"item_id": item_id, "expires_at": _future(), "is_one_time": False}
    payload.update(overrides)
    return client.post("/api/v1/shares", json=payload)

def _audit_count(db, action: str) -> int:
    db.expire_all()
    return db.query(AuditLog).filter_by(action=action).count()

def test_no_password_text_link_shows_text(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "the-text-content")
    token = _create_link(client, item["id"]).json()["token"]
    client.cookies.clear()

    resp = client.post(f"/api/v1/public/shares/{token}", json={})
    assert resp.status_code == 200
    assert resp.json() == {"type": "secret", "name": "secret", "text": "the-text-content"}
    assert _audit_count(db, audit.Action.SHARE_ACCESS) == 1

    page = client.get(f"/s/{token}")
    assert page.status_code == 200

def test_no_password_file_link_downloads(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_file(client, b"binary-bytes")
    token = _create_link(client, item["id"]).json()["token"]
    client.cookies.clear()

    meta = client.post(f"/api/v1/public/shares/{token}", json={})
    assert meta.status_code == 200 and meta.json()["type"] == "file"

    dl = client.get(f"/api/v1/public/shares/{token}/download")
    assert dl.status_code == 200
    assert dl.content == b"binary-bytes"

def test_web_file_link_flow(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_file(client, b"web-bytes", name="doc.txt")
    token = _create_link(client, item["id"]).json()["token"]
    client.cookies.clear()

    page = client.get(f"/s/{token}")
    assert page.status_code == 200
    assert "Download" in page.text

    dl = client.post(f"/s/{token}/download", data={})
    assert dl.status_code == 200
    assert dl.content == b"web-bytes"

def test_password_text_link_requires_correct_password(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "guarded")
    token = _create_link(client, item["id"], password="open-sesame").json()["token"]
    client.cookies.clear()

    assert client.post(f"/api/v1/public/shares/{token}", json={}).status_code == 401
    assert client.post(f"/api/v1/public/shares/{token}", json={"password": "nope"}).status_code == 403
    ok = client.post(f"/api/v1/public/shares/{token}", json={"password": "open-sesame"})
    assert ok.status_code == 200 and ok.json()["text"] == "guarded"
    assert _audit_count(db, audit.Action.SHARE_PASSWORD_FAILED) == 1

def test_password_file_link_download(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_file(client, b"locked-bytes")
    token = _create_link(client, item["id"], password="pw").json()["token"]
    client.cookies.clear()

    assert client.get(f"/api/v1/public/shares/{token}/download").status_code == 403
    ok = client.get(f"/api/v1/public/shares/{token}/download", params={"password": "pw"})
    assert ok.status_code == 200 and ok.content == b"locked-bytes"

def test_same_item_multiple_links_independent_passwords(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "shared-many-ways")
    t1 = _create_link(client, item["id"], password="alpha").json()["token"]
    t2 = _create_link(client, item["id"], password="beta").json()["token"]
    t3 = _create_link(client, item["id"]).json()["token"]
    client.cookies.clear()

    assert client.post(f"/api/v1/public/shares/{t1}", json={"password": "alpha"}).status_code == 200
    assert client.post(f"/api/v1/public/shares/{t2}", json={"password": "beta"}).status_code == 200
    assert client.post(f"/api/v1/public/shares/{t3}", json={}).status_code == 200
    assert client.post(f"/api/v1/public/shares/{t1}", json={"password": "beta"}).status_code == 403

def test_one_time_text_link_consumed_after_view(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "burn-after-reading")
    token = _create_link(client, item["id"], is_one_time=True).json()["token"]
    client.cookies.clear()

    assert client.post(f"/api/v1/public/shares/{token}", json={}).status_code == 200
    assert client.post(f"/api/v1/public/shares/{token}", json={}).status_code == 404

def test_one_time_file_link_consumed_after_download(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_file(client, b"one-time-file")
    token = _create_link(client, item["id"], is_one_time=True).json()["token"]
    client.cookies.clear()

    assert client.post(f"/api/v1/public/shares/{token}", json={}).status_code == 200
    assert client.get(f"/api/v1/public/shares/{token}/download").status_code == 200
    assert client.get(f"/api/v1/public/shares/{token}/download").status_code == 404
    assert client.post(f"/api/v1/public/shares/{token}", json={}).status_code == 404

def test_expired_link_returns_404(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "expires-soon")
    token = _create_link(
        client, item["id"], expires_at="2026-06-05T12:00:00+00:00"
    ).json()["token"]
    client.cookies.clear()

    with freeze_time("2026-06-06 00:00:00"):
        resp = client.post(f"/api/v1/public/shares/{token}", json={})
    assert resp.status_code == 404
    assert _audit_count(db, audit.Action.SHARE_INVALID_ACCESS) == 1

def test_one_time_expiry_whichever_first(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "x")
    token = _create_link(
        client, item["id"], is_one_time=True, expires_at="2026-06-05T12:00:00+00:00"
    ).json()["token"]
    client.cookies.clear()

    with freeze_time("2026-06-06 00:00:00"):
        assert client.post(f"/api/v1/public/shares/{token}", json={}).status_code == 404

def test_owner_can_revoke_link(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "to-be-revoked")
    link = _create_link(client, item["id"]).json()

    revoke = client.post(f"/api/v1/shares/{link['id']}/revoke")
    assert revoke.status_code == 200 and revoke.json()["is_active"] is False
    assert _audit_count(db, audit.Action.SHARE_REVOKE) == 1

    client.cookies.clear()
    assert client.post(f"/api/v1/public/shares/{link['token']}", json={}).status_code == 404

def test_create_share_with_past_expiry_rejected(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "x")
    resp = _create_link(client, item["id"], expires_at="2020-01-01T00:00:00+00:00")
    assert resp.status_code == 400

def test_share_create_is_audited(client, db):
    creds = make_active_user(db, email="owner@example.com")
    login(client, creds)
    item = _create_secret(client, "x")
    _create_link(client, item["id"])
    assert _audit_count(db, audit.Action.SHARE_CREATE) == 1
