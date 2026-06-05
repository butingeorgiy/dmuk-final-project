from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy.orm import Session

from app import audit
from app.core import security
from app.database import SessionLocal, create_all
from app.models import ROLE_ADMIN, User
from app.services import user_service

class AdminExistsError(Exception):
    pass

def create_admin(db: Session, *, full_name: str, email: str, password: str) -> tuple[User, str, str]:
    from email_validator import EmailNotValidError, validate_email

    full_name = (full_name or "").strip()
    if not full_name:
        raise ValueError("Full name is required")
    try:
        validate_email((email or "").strip(), check_deliverability=False)
    except EmailNotValidError as exc:
        raise ValueError(f"A valid email is required: {exc}")
    email = (email or "").strip().lower()
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if user_service.get_by_email(db, email) is not None:
        raise AdminExistsError(f"A user with email {email} already exists")

    secret = security.generate_totp_secret()
    user = User(
        full_name=full_name,
        email=email,
        password_hash=security.hash_password(password),
        totp_secret=secret,
        role=ROLE_ADMIN,
        is_active=True,
    )
    db.add(user)
    db.flush()

    audit.record(
        db,
        action=audit.Action.USER_CREATED,
        user_id=user.id,
        resource_type=audit.Resource.USER,
        resource_id=user.id,
        metadata={"email": email, "role": ROLE_ADMIN, "via": "cli"},
    )
    uri = security.totp_provisioning_uri(secret, email)
    return user, secret, uri

def _print_totp_enrollment(secret: str, uri: str, account: str) -> None:
    print("\nTwo-factor authentication (required for login):")
    print(f"  Secret key : {secret}")
    print(f"  otpauth URI: {uri}")
    print("\nScan this QR code with your authenticator app:\n")
    try:
        from app.core import qr

        print(qr.ansi_qr(qr.compact_totp_uri(secret, account)))
    except Exception:  # pragma: no cover
        print("  (Could not render QR in this terminal; use the Secret key below.)")
    print(
        "\nCan't scan (e.g. headless server)? In your authenticator choose "
        '"Enter a setup key", paste the Secret key above, and select Time-based.'
    )

def _cmd_create_admin(args: argparse.Namespace) -> int:
    full_name = args.full_name or input("Full name: ").strip()
    email = args.email or input("Email: ").strip()
    if args.password:
        password = args.password
    else:
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: passwords do not match", file=sys.stderr)
            return 1

    create_all()
    db = SessionLocal()
    try:
        user, secret, uri = create_admin(
            db, full_name=full_name, email=email, password=password
        )
        db.commit()
    except (AdminExistsError, ValueError) as exc:
        db.rollback()
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()

    print(f"\nAdministrator created: {user.full_name} <{user.email}> (id={user.id})")
    _print_totp_enrollment(secret, uri, user.email)
    print("\nYou can now sign in at the application URL.")
    return 0

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="app.cli", description="SecureShare CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_admin = sub.add_parser("create-admin", help="Create the first administrator")
    p_admin.add_argument("--full-name", dest="full_name", default=None)
    p_admin.add_argument("--email", dest="email", default=None)
    p_admin.add_argument("--password", dest="password", default=None)
    p_admin.set_defaults(func=_cmd_create_admin)
    return parser

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
