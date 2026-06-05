from __future__ import annotations

import pytest

from app.core import crypto

def test_aesgcm_round_trip():
    key = crypto.generate_dek()
    nonce, ct = crypto.encrypt(key, b"hello world")
    assert ct != b"hello world"
    assert crypto.decrypt(key, nonce, ct) == b"hello world"

def test_master_wrap_unwrap_round_trip():
    dek = crypto.generate_dek()
    blob = crypto.wrap_dek_with_master(dek)
    assert blob != dek
    assert crypto.unwrap_dek_with_master(blob) == dek

def test_argon2_derivation_is_deterministic_for_same_salt():
    salt = crypto.new_salt()
    k1 = crypto.derive_key_from_password("s3cret", salt)
    k2 = crypto.derive_key_from_password("s3cret", salt)
    assert k1 == k2
    assert len(k1) == crypto.DEK_SIZE

def test_argon2_derivation_differs_with_different_salt():
    k1 = crypto.derive_key_from_password("s3cret", crypto.new_salt())
    k2 = crypto.derive_key_from_password("s3cret", crypto.new_salt())
    assert k1 != k2

def test_password_wrap_unwrap_round_trip():
    dek = crypto.generate_dek()
    salt, blob = crypto.wrap_dek_with_password(dek, "correct horse")
    assert crypto.unwrap_dek_with_password(blob, salt, "correct horse") == dek

def test_password_unwrap_wrong_password_raises():
    dek = crypto.generate_dek()
    salt, blob = crypto.wrap_dek_with_password(dek, "right-password")
    with pytest.raises(crypto.DecryptionError):
        crypto.unwrap_dek_with_password(blob, salt, "wrong-password")

def test_gcm_tag_rejects_tampered_ciphertext():
    key = crypto.generate_dek()
    nonce, ct = crypto.encrypt(key, b"sensitive content")
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, nonce, bytes(tampered))
