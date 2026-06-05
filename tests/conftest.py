from __future__ import annotations

import base64
import os
import tempfile
import time

os.environ.setdefault("MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
os.environ.setdefault("JWT_SECRET", "test-jwt-secret")
os.environ.setdefault("SMTP_USER", "noreply@example.com")
os.environ.setdefault("SMTP_PASSWORD", "test-password")
os.environ["APP_BASE_URL"] = "http://testserver"
os.environ["STORAGE_DIR"] = tempfile.mkdtemp(prefix="secureshare-test-store-")

_DEFAULT_DB = "postgresql+psycopg2://secureshare:secureshare@db:5432/secureshare"
_SOURCE_URL = os.environ.get("DATABASE_URL", _DEFAULT_DB)

from sqlalchemy.engine import make_url  # noqa: E402

_src = make_url(_SOURCE_URL)
_TEST_DB_NAME = (_src.database or "secureshare") + "_test"
_TEST_URL = _src.set(database=_TEST_DB_NAME)
os.environ["DATABASE_URL"] = _TEST_URL.render_as_string(hide_password=False)

def _ensure_test_database() -> None:
    import psycopg2

    last_err = None
    for _ in range(30):
        try:
            conn = psycopg2.connect(
                host=_src.host,
                port=_src.port,
                user=_src.username,
                password=_src.password,
                dbname="postgres",
            )
            conn.autocommit = True
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (_TEST_DB_NAME,))
                    if cur.fetchone() is None:
                        cur.execute(f'CREATE DATABASE "{_TEST_DB_NAME}"')
            finally:
                conn.close()
            return
        except Exception as exc:  # pragma: no cover
            last_err = exc
            time.sleep(1.0)
    raise RuntimeError(f"Could not prepare test database: {last_err}")

_ensure_test_database()

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.cli import create_admin  # noqa: E402
from app.core import security  # noqa: E402
from app.database import Base, SessionLocal, create_all, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ROLE_USER, User  # noqa: E402
from app.services import settings_service  # noqa: E402

create_all()

def _truncate_all() -> None:
    tables = ", ".join(f'"{t.name}"' for t in reversed(Base.metadata.sorted_tables))
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))

@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c

@pytest.fixture(autouse=True)
def clean_db(client):
    _truncate_all()
    db = SessionLocal()
    try:
        settings_service.ensure_defaults(db)
        db.commit()
    finally:
        db.close()
    client.cookies.clear()
    yield

@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()

@pytest.fixture(autouse=True)
def mock_smtp(monkeypatch):
    sent: list[dict] = []

    def _fake_send_message(to_email, subject, text_body, html_body=None):
        sent.append(
            {"to": to_email, "subject": subject, "text": text_body, "html": html_body}
        )

    monkeypatch.setattr("app.core.email.send_message", _fake_send_message)
    return sent

def make_active_user(
    db, *, email: str, password: str = "Password123", role: str = ROLE_USER
) -> dict:
    secret = security.generate_totp_secret()
    user = User(
        full_name=f"Test {email}",
        email=email.lower(),
        password_hash=security.hash_password(password),
        totp_secret=secret,
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "password": password, "secret": secret}

def login(client, creds: dict) -> None:
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "email": creds["email"],
            "password": creds["password"],
            "totp_code": security.current_totp(creds["secret"]),
        },
    )
    assert resp.status_code == 200, resp.text

@pytest.fixture
def admin(db) -> dict:
    user, secret, _uri = create_admin(
        db, full_name="Admin User", email="admin@example.com", password="AdminPass123"
    )
    db.commit()
    return {"id": user.id, "email": user.email, "password": "AdminPass123", "secret": secret}

@pytest.fixture
def admin_client(client, admin):
    login(client, admin)
    return client

@pytest.fixture
def user(db) -> dict:
    return make_active_user(db, email="user@example.com")

@pytest.fixture
def user_client(client, user):
    login(client, user)
    return client
