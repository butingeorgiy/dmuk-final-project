from __future__ import annotations

import pytest

from app import audit
from app.cli import AdminExistsError, create_admin
from app.models import ROLE_ADMIN, AuditLog

def test_create_admin_creates_active_bcrypt_admin(db):
    user, secret, uri = create_admin(
        db, full_name="Jane Admin", email="Jane@Example.com", password="StrongPass1"
    )
    db.commit()

    assert user.role == ROLE_ADMIN
    assert user.is_active is True
    assert user.email == "jane@example.com"
    assert user.password_hash and user.password_hash.startswith("$2")
    assert user.totp_secret == secret
    assert uri.startswith("otpauth://")

    entry = db.query(AuditLog).filter_by(action=audit.Action.USER_CREATED).one()
    assert entry.user_id == user.id
    assert entry.extra_metadata["via"] == "cli"

def test_create_admin_duplicate_email_raises(db):
    create_admin(db, full_name="A", email="dup@example.com", password="StrongPass1")
    db.commit()
    with pytest.raises(AdminExistsError):
        create_admin(db, full_name="B", email="dup@example.com", password="StrongPass1")

@pytest.mark.parametrize(
    "full_name,email,password",
    [
        ("", "a@example.com", "StrongPass1"),
        ("Name", "not-an-email", "StrongPass1"),
        ("Name", "a@example.com", "short"),
    ],
)
def test_create_admin_invalid_inputs_raise(db, full_name, email, password):
    with pytest.raises(ValueError):
        create_admin(db, full_name=full_name, email=email, password=password)

def test_cli_main_create_admin(monkeypatch, capsys, db):
    from app import cli

    rc = cli.main(
        [
            "create-admin",
            "--full-name",
            "CLI Admin",
            "--email",
            "cli@example.com",
            "--password",
            "StrongPass1",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Administrator created" in out
    assert "otpauth://" in out

def test_cli_main_duplicate_returns_error(db):
    from app import cli

    args = [
        "create-admin",
        "--full-name",
        "Dup",
        "--email",
        "dupcli@example.com",
        "--password",
        "StrongPass1",
    ]
    assert cli.main(args) == 0
    assert cli.main(args) == 1

def test_cli_interactive_password_mismatch(monkeypatch):
    from app import cli

    def fake_getpass(prompt=""):
        return "FirstPass1" if "Confirm" not in prompt else "SecondPass2"

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    rc = cli.main(["create-admin", "--full-name", "Iface", "--email", "iface@example.com"])
    assert rc == 1

def test_cli_interactive_success(monkeypatch, db):
    from app import cli

    monkeypatch.setattr("getpass.getpass", lambda prompt="": "GoodPass123")
    rc = cli.main(["create-admin", "--full-name", "Iface2", "--email", "iface2@example.com"])
    assert rc == 0

def test_cli_interactive_with_input_prompts(monkeypatch, db):
    from app import cli

    answers = iter(["Iface3", "iface3@example.com"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "GoodPass123")
    assert cli.main(["create-admin"]) == 0

def test_cli_qr_render_fallback(monkeypatch, db):
    from app import cli
    from app.core import qr

    def _boom(*a, **k):
        raise RuntimeError("no qr here")

    monkeypatch.setattr(qr, "ansi_qr", _boom)
    rc = cli.main(
        ["create-admin", "--full-name", "QRF", "--email", "qrf@example.com", "--password", "GoodPass123"]
    )
    assert rc == 0
