"""
Custom column types.

UTCDateTime fixes a SQLite quirk: SQLite stores datetimes as plain text and gives them back
WITHOUT a time zone. A browser then reads "13:58" as local time, and "just now" shows up as
"6 hours ago". This type re-attaches UTC to every datetime read from the database, so the
API always sends e.g. "2026-11-20T13:58:00+00:00".
"""

from datetime import datetime, timezone

from sqlalchemy import DateTime
from sqlalchemy.types import TypeDecorator


class UTCDateTime(TypeDecorator):
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc) if value is not None else None

    def process_result_value(self, value: datetime | None, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value
