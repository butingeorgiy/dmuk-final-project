from __future__ import annotations

import pytest

from app import audit
from app.core import crypto, storage
from app.models import AuditLog, Item

def test_create_secret_is_encrypted_at_rest(user_client, db):
    resp = user_client.post(
        "/api/v1/items/secrets", json={"name": "API key", "content": "s3cr3t-value"}
    )
    assert resp.status_code == 201
    item_id = resp.json()["id"]

    item = db.get(Item, item_id)
    assert item.type == "secret"
    assert item.ciphertext is not None
    assert b"s3cr3t-value" not in item.ciphertext
    assert item.stored_uuid is None

    dek = crypto.unwrap_dek_with_master(item.wrapped_dek)
    assert crypto.decrypt(dek, item.nonce, item.ciphertext) == b"s3cr3t-value"
    assert db.query(AuditLog).filter_by(action=audit.Action.SECRET_CREATE).count() == 1

def test_upload_file_stores_ciphertext_only(user_client, db):
    plaintext = b"PLAINTEXT-FILE-BODY-12345"
    resp = user_client.post(
        "/api/v1/items/files", files={"file": ("report.bin", plaintext, "application/octet-stream")}
    )
    assert resp.status_code == 201
    item = db.get(Item, resp.json()["id"])
    assert item.type == "file"
    assert item.stored_uuid is not None
    assert item.original_name == "report.bin"
    assert item.size == len(plaintext)

    on_disk = storage.read_ciphertext(item.stored_uuid)
    assert on_disk != plaintext
    assert plaintext not in on_disk

    dek = crypto.unwrap_dek_with_master(item.wrapped_dek)
    assert crypto.decrypt(dek, item.nonce, on_disk) == plaintext
    assert db.query(AuditLog).filter_by(action=audit.Action.FILE_UPLOAD).count() == 1

def test_owner_downloads_file_round_trip(user_client, db):
    plaintext = b"hello-download"
    item_id = user_client.post(
        "/api/v1/items/files", files={"file": ("a.txt", plaintext, "text/plain")}
    ).json()["id"]

    resp = user_client.get(f"/api/v1/items/{item_id}/content")
    assert resp.status_code == 200
    assert resp.content == plaintext
    assert "attachment" in resp.headers["content-disposition"]
    assert db.query(AuditLog).filter_by(action=audit.Action.ITEM_DOWNLOAD).count() == 1

def test_owner_reveals_secret(user_client, db):
    item_id = user_client.post(
        "/api/v1/items/secrets", json={"name": "note", "content": "remember me"}
    ).json()["id"]
    resp = user_client.get(f"/api/v1/items/{item_id}/content")
    assert resp.status_code == 200
    assert resp.json()["content"] == "remember me"

def test_delete_file_removes_ciphertext_and_record(user_client, db):
    item_id = user_client.post(
        "/api/v1/items/files", files={"file": ("x.bin", b"abc", "application/octet-stream")}
    ).json()["id"]
    stored_uuid = db.get(Item, item_id).stored_uuid
    assert storage.read_ciphertext(stored_uuid)

    resp = user_client.delete(f"/api/v1/items/{item_id}")
    assert resp.status_code == 200

    db.expire_all()
    assert db.get(Item, item_id) is None
    with pytest.raises(FileNotFoundError):
        storage.read_ciphertext(stored_uuid)
    assert db.query(AuditLog).filter_by(action=audit.Action.ITEM_DELETE).count() == 1

def test_get_missing_item_returns_404(user_client):
    assert user_client.get("/api/v1/items/99999").status_code == 404
    assert user_client.get("/api/v1/items/99999/content").status_code == 404
    assert user_client.delete("/api/v1/items/99999").status_code == 404
