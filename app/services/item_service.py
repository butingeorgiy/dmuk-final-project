from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.core import crypto, storage
from app.models import ITEM_FILE, ITEM_SECRET, Item

def create_secret(
    db: Session, *, owner_id: int, name: str, plaintext: str, ip: str | None
) -> Item:
    name = (name or "").strip() or "Untitled secret"
    data = plaintext.encode("utf-8")

    dek = crypto.generate_dek()
    nonce, ciphertext = crypto.encrypt(dek, data)
    wrapped_dek = crypto.wrap_dek_with_master(dek)

    item = Item(
        owner_id=owner_id,
        type=ITEM_SECRET,
        original_name=name,
        stored_uuid=None,
        ciphertext=ciphertext,
        nonce=nonce,
        wrapped_dek=wrapped_dek,
        size=len(data),
    )
    db.add(item)
    db.flush()

    audit.record(
        db,
        action=audit.Action.SECRET_CREATE,
        user_id=owner_id,
        ip=ip,
        resource_type=audit.Resource.SECRET,
        resource_id=item.id,
        metadata={"name": name},
    )
    return item

def store_file(
    db: Session, *, owner_id: int, filename: str, data: bytes, ip: str | None
) -> Item:
    filename = (filename or "").strip() or "file"

    dek = crypto.generate_dek()
    nonce, ciphertext = crypto.encrypt(dek, data)
    wrapped_dek = crypto.wrap_dek_with_master(dek)

    stored_uuid = storage.new_stored_uuid()
    storage.write_ciphertext(stored_uuid, ciphertext)

    item = Item(
        owner_id=owner_id,
        type=ITEM_FILE,
        original_name=filename,
        stored_uuid=stored_uuid,
        ciphertext=None,
        nonce=nonce,
        wrapped_dek=wrapped_dek,
        size=len(data),
    )
    db.add(item)
    db.flush()

    audit.record(
        db,
        action=audit.Action.FILE_UPLOAD,
        user_id=owner_id,
        ip=ip,
        resource_type=audit.Resource.FILE,
        resource_id=item.id,
        metadata={"name": filename, "size": len(data)},
    )
    return item

def list_items(db: Session, owner_id: int) -> list[Item]:
    return list(
        db.scalars(
            select(Item).where(Item.owner_id == owner_id).order_by(Item.created_at.desc())
        )
    )

def get_item(db: Session, item_id: int) -> Item | None:
    return db.get(Item, item_id)

def get_owned_item(db: Session, item_id: int, owner_id: int) -> Item | None:
    item = db.get(Item, item_id)
    if item is None or item.owner_id != owner_id:
        return None
    return item

def item_dek(item: Item) -> bytes:
    return crypto.unwrap_dek_with_master(item.wrapped_dek)

def decrypt_secret(item: Item) -> str:
    dek = item_dek(item)
    return crypto.decrypt(dek, item.nonce, item.ciphertext).decode("utf-8")

def decrypt_file(item: Item) -> bytes:
    dek = item_dek(item)
    ciphertext = storage.read_ciphertext(item.stored_uuid)
    return crypto.decrypt(dek, item.nonce, ciphertext)

def read_plaintext(item: Item) -> bytes:
    if item.type == ITEM_FILE:
        return decrypt_file(item)
    return decrypt_secret(item).encode("utf-8")

def owner_read_secret(db: Session, *, item: Item, actor_id: int, ip: str | None) -> str:
    text = decrypt_secret(item)
    audit.record(
        db,
        action=audit.Action.ITEM_DOWNLOAD,
        user_id=actor_id,
        ip=ip,
        resource_type=audit.Resource.SECRET,
        resource_id=item.id,
        metadata={"name": item.original_name},
    )
    return text

def owner_download_file(db: Session, *, item: Item, actor_id: int, ip: str | None) -> bytes:
    data = decrypt_file(item)
    audit.record(
        db,
        action=audit.Action.ITEM_DOWNLOAD,
        user_id=actor_id,
        ip=ip,
        resource_type=audit.Resource.FILE,
        resource_id=item.id,
        metadata={"name": item.original_name},
    )
    return data

def delete_item(db: Session, *, item: Item, actor_id: int, ip: str | None) -> None:
    resource_type = audit.Resource.FILE if item.type == ITEM_FILE else audit.Resource.SECRET
    if item.type == ITEM_FILE and item.stored_uuid:
        storage.delete_ciphertext(item.stored_uuid)

    audit.record(
        db,
        action=audit.Action.ITEM_DELETE,
        user_id=actor_id,
        ip=ip,
        resource_type=resource_type,
        resource_id=item.id,
        metadata={"name": item.original_name},
    )
    db.delete(item)
    db.flush()
