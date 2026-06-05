from __future__ import annotations

import time
from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

class Base(DeclarativeBase):
    pass

_settings = get_settings()

engine = create_engine(
    _settings.database_url,
    pool_pre_ping=True,
    future=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)

def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def create_all() -> None:
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

def init_db(retries: int = 30, delay: float = 2.0) -> None:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with engine.connect():
                pass
            break
        except Exception as exc:  # pragma: no cover
            last_err = exc
            print(f"[init_db] database not ready (attempt {attempt}/{retries}): {exc}")
            time.sleep(delay)
    else:  # pragma: no cover
        raise RuntimeError(f"Database never became available: {last_err}")

    create_all()
    _seed_defaults()

def _seed_defaults() -> None:
    from app.services import settings_service

    db = SessionLocal()
    try:
        settings_service.ensure_defaults(db)
        db.commit()
    finally:
        db.close()
