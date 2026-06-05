from __future__ import annotations

import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

NONCE_SIZE = 12
SALT_SIZE = 16
DEK_SIZE = 32

_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST = 64 * 1024
_ARGON2_PARALLELISM = 4

class DecryptionError(Exception):
    pass

def generate_dek() -> bytes:
    return os.urandom(DEK_SIZE)

def new_nonce() -> bytes:
    return os.urandom(NONCE_SIZE)

def new_salt() -> bytes:
    return os.urandom(SALT_SIZE)

def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    nonce = new_nonce()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce, ciphertext

def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise DecryptionError("GCM authentication failed") from exc

def _master_key() -> bytes:
    return get_settings().master_key_bytes

def wrap_dek_with_master(dek: bytes) -> bytes:
    nonce, ct = encrypt(_master_key(), dek)
    return nonce + ct

def unwrap_dek_with_master(blob: bytes) -> bytes:
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return decrypt(_master_key(), nonce, ct)

def derive_key_from_password(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=_ARGON2_TIME_COST,
        memory_cost=_ARGON2_MEMORY_COST,
        parallelism=_ARGON2_PARALLELISM,
        hash_len=DEK_SIZE,
        type=Type.ID,
    )

def wrap_dek_with_password(dek: bytes, password: str) -> tuple[bytes, bytes]:
    salt = new_salt()
    key = derive_key_from_password(password, salt)
    nonce, ct = encrypt(key, dek)
    return salt, nonce + ct

def unwrap_dek_with_password(blob: bytes, salt: bytes, password: str) -> bytes:
    key = derive_key_from_password(password, salt)
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return decrypt(key, nonce, ct)
