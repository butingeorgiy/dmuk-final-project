from __future__ import annotations

import uuid
from pathlib import Path

from app.config import get_settings

def _base_dir() -> Path:
    path = Path(get_settings().storage_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path

def new_stored_uuid() -> str:
    return uuid.uuid4().hex

def path_for(stored_uuid: str) -> Path:
    return _base_dir() / stored_uuid

def write_ciphertext(stored_uuid: str, data: bytes) -> None:
    path_for(stored_uuid).write_bytes(data)

def read_ciphertext(stored_uuid: str) -> bytes:
    return path_for(stored_uuid).read_bytes()

def delete_ciphertext(stored_uuid: str) -> None:
    try:
        path_for(stored_uuid).unlink()
    except FileNotFoundError:
        pass
