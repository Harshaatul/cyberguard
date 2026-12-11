"""
Everything the Command Center shows, built from real database rows.

Rule from the blueprint: never show invented numbers. A module that is not built yet is
reported as "not live", and the dashboard shows an honest empty state for it.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.gamification.clock import local_date, local_today
from app.gamification.levels import progress_for_xp
from app.models.gamification import XPLedger
from app.models.user import User, UserProfile
from app.navigation import NAV_ITEMS
from app.services import academy_service


def leaderboard_position(db: Session, user: User) -> tuple[int, int]:
    """Your place by total XP (ties go to whoever joined first), and the number of players."""
    mine = user.profile.total_xp
    ahead = db.scalar(
        select(func.count()).select_from(UserProfile).join(User).where(
            User.is_active.is_(True),
            or_(UserProfile.total_xp > mine,
                and_(UserProfile.total_xp == mine, UserProfile.user_id < user.id)),
        )
    ) or 0
    total = db.scalar(select(func.count()).select_from(User).where(User.is_active.is_(True))) or 0
    return ahead + 1, total


def leaderboard_preview(db: Session, user: User, size: int = 5) -> list[dict]:
    rows = db.execute(
        select(UserProfile, User.username).join(User).where(User.is_active.is_(True))
        .order_by(UserProfile.total_xp.desc(), UserProfile.user_id.asc()).limit(size)
    ).all()
    board = [
        {"position": i + 1, "name": profile.display_name, "level": progress_for_xp(profile.total_xp).level,
         "xp": profile.total_xp, "is_you": profile.user_id == user.id}
        for i, (profile, _username) in enumerate(rows)
    ]
    if not any(row["is_you"] for row in board):
        position, _ = leaderboard_position(db, user)
        profile = user.profile
        board.append({"position": position, "name": profile.display_name,
                      "level": progress_for_xp(profile.total_xp).level, "xp": profile.total_xp,
                      "is_you": True})
    return board


def weekly_xp(db: Session, user: User, now: datetime | None = None) -> list[dict]:
    """XP earned on each of the last 7 days, in the player's own time zone."""
    now = now or datetime.now(timezone.utc)
    zone = user.profile.timezone
    today = local_today(zone, now)
    days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    totals = {day: 0 for day in days}
    rows = db.execute(
        select(XPLedger.created_at, XPLedger.xp).where(
            XPLedger.user_id == user.id, XPLedger.created_at >= now - timedelta(days=8))
    ).all()
    for created_at, xp in rows:
        day = local_date(created_at, zone)
        if day in totals:
            totals[day] += xp
    return [{"date": day.isoformat(), "label": day.strftime("%a"), "xp": totals[day]} for day in days]


def recent_activity(db: Session, user: User, limit: int = 6) -> list[dict]:
    rows = db.scalars(
        select(XPLedger).where(XPLedger.user_id == user.id)
        .order_by(XPLedger.created_at.desc(), XPLedger.id.desc()).limit(limit)
    ).all()
    return [{"reason": r.reason, "xp": r.xp, "coins": r.coins, "at": r.created_at} for r in rows]


def build_dashboard(db: Session, user: User) -> dict:
    profile = user.profile
    progress = progress_for_xp(profile.total_xp)
    position, players = leaderboard_position(db, user)

    return {
        "player": {
            "display_name": profile.display_name,
            "level": progress.level,
            "rank_title": progress.rank_title,
            "next_rank_title": progress.next_rank_title,
            "total_xp": profile.total_xp,
            "xp_into_level": progress.xp_into_level,
            "xp_for_next": progress.xp_for_next,
            "level_percent": progress.percent,
            "coins": profile.coins,
            "position": position,
            "players": players,
        },
        "academy": academy_service.dashboard_summary(db, user),
        "weekly_xp": weekly_xp(db, user),
        "recent_activity": recent_activity(db, user),
        "leaderboard": leaderboard_preview(db, user),
        "modules": {item.key: {"live": item.is_live, "phase": item.phase,
                               "label": item.label, "url": item.url} for item in NAV_ITEMS},
    }
