"""
Time helpers: dates in the player's own time zone (used by the weekly XP chart).

A "day" must be the player's LOCAL day. If you train at 11 pm in India, that counts for
today, even though it is already tomorrow in UTC.

Windows note: Python on Windows has no built-in time-zone database, which is why
`tzdata` is in requirements.txt. If a zone is still missing we fall back to UTC.
"""

from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def zone_for(name: str | None):
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


def local_date(moment: datetime, zone_name: str | None) -> date:
    """The calendar date of a UTC moment, as seen in the player's time zone."""
    if moment.tzinfo is None:  # SQLite returns naive datetimes; we always store UTC
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(zone_for(zone_name)).date()


def local_today(zone_name: str | None, now: datetime | None = None) -> date:
    return local_date(now or datetime.now(timezone.utc), zone_name)
