from __future__ import annotations

from datetime import timedelta, timezone

from app.core import security
from app.models import Item, utcnow
from tests.conftest import login, make_active_user

def _future_local() -> str:
    return (utcnow() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")

def test_login_page_renders(client):
    resp = client.get("/login")
    assert resp.status_code == 200
    assert "Sign in" in resp.text

def test_root_redirects_to_login_when_anonymous(client):
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login"

def test_dashboard_requires_login_redirects(client):
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")

def test_web_login_wrong_credentials_shows_error(client, user):
    resp = client.post(
        "/login",
        data={"email": user["email"], "password": "bad", "totp_code": "000000"},
    )
    assert resp.status_code == 401
    assert "Invalid email or password" in resp.text

def test_web_login_success_sets_cookie(client, user):
    resp = client.post(
        "/login",
        data={
            "email": user["email"],
            "password": user["password"],
            "totp_code": security.current_totp(user["secret"]),
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/dashboard"
    assert client.get("/dashboard").status_code == 200

def test_web_logout(user_client):
    resp = user_client.post("/logout", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login")

def test_dashboard_empty_state(user_client):
    resp = user_client.get("/dashboard")
    assert resp.status_code == 200
    assert "No files or secrets yet" in resp.text

def test_web_create_secret_and_list(user_client):
    create = user_client.post(
        "/dashboard/secrets",
        data={"name": "Web Secret", "content": "hidden"},
        follow_redirects=False,
    )
    assert create.status_code == 303
    page = user_client.get("/dashboard")
    assert "Web Secret" in page.text

def test_web_upload_file_and_reveal_download(user_client, db):
    user_client.post(
        "/dashboard/files",
        files={"file": ("notes.txt", b"file-body", "text/plain")},
        follow_redirects=False,
    )
    secret_id = user_client.post(
        "/api/v1/items/secrets", json={"name": "rev", "content": "revealed-text"}
    ).json()["id"]

    reveal = user_client.get(f"/dashboard/items/{secret_id}/reveal")
    assert reveal.status_code == 200
    assert "revealed-text" in reveal.text

    db.expire_all()
    file_item = db.query(Item).filter_by(type="file", original_name="notes.txt").one()
    dl = user_client.get(f"/dashboard/items/{file_item.id}/download")
    assert dl.status_code == 200
    assert dl.content == b"file-body"

def test_shares_page_empty_state(user_client):
    resp = user_client.get("/shares")
    assert resp.status_code == 200
    assert "No share links yet" in resp.text

def test_web_create_and_revoke_share(user_client, db):
    item_id = user_client.post(
        "/api/v1/items/secrets", json={"name": "to share", "content": "c"}
    ).json()["id"]

    create = user_client.post(
        "/shares",
        data={"item_id": str(item_id), "expires_at": _future_local()},
        follow_redirects=False,
    )
    assert create.status_code == 303

    from app.models import ShareLink

    db.expire_all()
    link = db.query(ShareLink).filter_by(item_id=item_id).one()
    page = user_client.get("/shares")
    assert link.token in page.text

    revoke = user_client.post(f"/shares/{link.id}/revoke", follow_redirects=False)
    assert revoke.status_code == 303
    db.expire_all()
    assert db.query(ShareLink).filter_by(id=link.id).one().is_active is False

def test_admin_page_renders_for_admin(admin_client):
    resp = admin_client.get("/admin")
    assert resp.status_code == 200
    assert "Administration" in resp.text
    assert "Audit log" in resp.text

def test_admin_page_forbidden_for_regular_user(user_client):
    resp = user_client.get("/admin", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/dashboard")

def test_web_admin_creates_user(admin_client, db, mock_smtp):
    resp = admin_client.post(
        "/admin/users",
        data={"full_name": "Web Invitee", "email": "webinvitee@example.com"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert len(mock_smtp) == 1
    page = admin_client.get("/admin")
    assert "webinvitee@example.com" in page.text
    assert "Pending activation" in page.text

def test_web_admin_settings_update(admin_client):
    resp = admin_client.post(
        "/admin/settings", data={"invite_ttl_hours": "5"}, follow_redirects=False
    )
    assert resp.status_code == 303
    assert admin_client.get("/api/v1/admin/settings").json()["invite_ttl_hours"] == 5

def test_web_admin_delete_user(admin_client, db):
    victim = make_active_user(db, email="webvictim@example.com")
    resp = admin_client.post(f"/admin/users/{victim['id']}/delete", follow_redirects=False)
    assert resp.status_code == 303
    from app.models import User

    db.expire_all()
    assert db.get(User, victim["id"]) is None

def test_share_not_found_page(client):
    resp = client.get("/s/nonexistent-token")
    assert resp.status_code == 404
    assert "unavailable" in resp.text.lower()

def test_password_share_page_prompts(client, db):
    creds = make_active_user(db, email="owner-web@example.com")
    login(client, creds)
    item = client.post("/api/v1/items/secrets", json={"name": "s", "content": "c"}).json()
    from datetime import timezone

    token = client.post(
        "/api/v1/shares",
        json={
            "item_id": item["id"],
            "expires_at": (utcnow() + timedelta(days=1)).astimezone(timezone.utc).isoformat(),
            "password": "pw",
        },
    ).json()["token"]
    client.cookies.clear()

    page = client.get(f"/s/{token}")
    assert page.status_code == 200
    assert "Password required" in page.text

    bad = client.post(f"/s/{token}", data={"password": "nope"})
    assert bad.status_code == 401
    assert "Incorrect password" in bad.text

    ok = client.post(f"/s/{token}", data={"password": "pw"})
    assert ok.status_code == 200
    assert "c" in ok.text
