from __future__ import annotations

from datetime import timedelta, timezone

from app.core import security
from app.core.email import EmailError
from app.models import Invite, User, utcnow
from tests.conftest import login, make_active_user

def _future_local() -> str:
    return (utcnow() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")

def _raise_email(*a, **k):
    raise EmailError("smtp down")

def test_login_page_redirects_when_authed(user_client):
    r = user_client.get("/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"

def test_index_redirects_to_dashboard_when_authed(user_client):
    r = user_client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"

def test_activate_post_invalid_token(client):
    r = client.post(
        "/activate/bad-token",
        data={"password": "Password123", "password_confirm": "Password123", "totp_code": "123456"},
        follow_redirects=False,
    )
    assert r.status_code == 410

def test_activate_post_short_password(client, admin_client, db):
    admin_client.post("/api/v1/admin/users", json={"full_name": "Z", "email": "shortpw2@example.com"})
    db.expire_all()
    u = db.query(User).filter_by(email="shortpw2@example.com").one()
    inv = db.query(Invite).filter_by(user_id=u.id).one()
    client.get(f"/activate/{inv.token}")
    db.expire_all()
    secret = db.query(User).filter_by(email="shortpw2@example.com").one().totp_secret
    r = client.post(
        f"/activate/{inv.token}",
        data={"password": "short", "password_confirm": "short", "totp_code": security.current_totp(secret)},
        follow_redirects=False,
    )
    assert r.status_code == 400

def test_reveal_wrong_type_redirects(user_client):
    fid = user_client.post(
        "/api/v1/items/files", files={"file": ("f.bin", b"x", "application/octet-stream")}
    ).json()["id"]
    r = user_client.get(f"/dashboard/items/{fid}/reveal", follow_redirects=False)
    assert r.status_code == 303

def test_reveal_missing_redirects(user_client):
    assert user_client.get("/dashboard/items/99999/reveal", follow_redirects=False).status_code == 303

def test_download_wrong_type_redirects(user_client):
    sid = user_client.post("/api/v1/items/secrets", json={"name": "n", "content": "c"}).json()["id"]
    r = user_client.get(f"/dashboard/items/{sid}/download", follow_redirects=False)
    assert r.status_code == 303

def test_web_delete_item_success_and_missing(user_client):
    sid = user_client.post("/api/v1/items/secrets", json={"name": "n", "content": "c"}).json()["id"]
    assert user_client.post(f"/dashboard/items/{sid}/delete", follow_redirects=False).status_code == 303
    assert user_client.post("/dashboard/items/99999/delete", follow_redirects=False).status_code == 303

def test_web_share_item_not_found(user_client):
    r = user_client.post(
        "/shares", data={"item_id": "99999", "expires_at": _future_local()}, follow_redirects=False
    )
    assert r.status_code == 303

def test_web_share_invalid_expiry(user_client):
    item = user_client.post("/api/v1/items/secrets", json={"name": "n", "content": "c"}).json()
    r = user_client.post(
        "/shares", data={"item_id": str(item["id"]), "expires_at": "not-a-date"}, follow_redirects=False
    )
    assert r.status_code == 303

def test_web_share_past_expiry(user_client):
    item = user_client.post("/api/v1/items/secrets", json={"name": "n", "content": "c"}).json()
    r = user_client.post(
        "/shares", data={"item_id": str(item["id"]), "expires_at": "2020-01-01T00:00"}, follow_redirects=False
    )
    assert r.status_code == 303

def test_web_revoke_missing_link(user_client):
    assert user_client.post("/shares/99999/revoke", follow_redirects=False).status_code == 303

def test_web_password_post_invalid_token(client):
    assert client.post("/s/bad-token", data={"password": "x"}).status_code == 404

def test_web_download_invalid_token(client):
    assert client.post("/s/bad-token/download", data={}).status_code == 404

def test_web_download_wrong_password(client, db):
    creds = make_active_user(db, email="wp@example.com")
    login(client, creds)
    item = client.post(
        "/api/v1/items/files", files={"file": ("f.bin", b"x", "application/octet-stream")}
    ).json()
    token = client.post(
        "/api/v1/shares",
        json={
            "item_id": item["id"],
            "expires_at": (utcnow() + timedelta(days=1)).astimezone(timezone.utc).isoformat(),
            "password": "pw",
        },
    ).json()["token"]
    client.cookies.clear()
    r = client.post(f"/s/{token}/download", data={"password": "wrong"})
    assert r.status_code == 401
    assert "Incorrect password" in r.text

def test_web_admin_duplicate_user(admin_client):
    admin_client.post("/admin/users", data={"full_name": "A", "email": "dupweb@example.com"})
    r = admin_client.post("/admin/users", data={"full_name": "B", "email": "dupweb@example.com"})
    assert r.status_code == 200
    assert "already exists" in r.text

def test_web_admin_create_value_error(admin_client):
    r = admin_client.post("/admin/users", data={"full_name": "   ", "email": "x@example.com"}, follow_redirects=False)
    assert r.status_code == 303

def test_web_admin_create_email_error(admin_client, monkeypatch):
    monkeypatch.setattr("app.core.email.send_message", _raise_email)
    r = admin_client.post("/admin/users", data={"full_name": "N", "email": "eerr2@example.com"}, follow_redirects=False)
    assert r.status_code == 303

def test_web_admin_delete_self(admin_client, admin):
    r = admin_client.post(f"/admin/users/{admin['id']}/delete", follow_redirects=False)
    assert r.status_code == 303

def test_web_admin_settings_invalid(admin_client):
    r = admin_client.post("/admin/settings", data={"invite_ttl_hours": "0"}, follow_redirects=False)
    assert r.status_code == 303
