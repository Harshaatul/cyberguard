"""
Database connection.

- `engine`       : the connection to the SQLite file.
- `SessionLocal` : a factory that creates a new database session (a "conversation" with the DB).
- `Base`         : every table class (model) inherits from this.
- `get_db()`     : a FastAPI dependency that gives each request its own session
                   and always closes it afterwards.
"""

from collections.abc import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Parent class for all models. SQLAlchemy collects every table defined from it."""


def build_engine(database_url: str) -> Engine:
    """Create an engine. SQLite needs check_same_thread=False because FastAPI uses threads."""
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, connect_args=connect_args)

    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record) -> None:
            # SQLite does NOT enforce foreign keys unless we switch it on for every connection.
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            # WAL mode lets reads happen while a write is in progress (smoother live updates).
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


engine = build_engine(get_settings().database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """Give one request one database session, then close it - even if an error happens."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
