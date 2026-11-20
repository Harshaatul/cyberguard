"""
Everything the Command Center shows, built from real database rows.

Rule from the blueprint: never show invented numbers. A module that is not built yet is
reported as "not live", and the dashboard shows an honest empty state for it.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.gamification.avatars import get_avatar
from app.gamification.clock import local_date, local_today
from app.gamification.levels import progress_for_xp
from app.gamification.rewards import STREAK_MILESTONES, compute_streak
from app.models.gamification import Badge, UserBadge, XPLedger
from app.models.user import User, UserProfile
from app.navigation import NAV_ITEMS
from app.services import academy_service


def avatar_dict(key: str | None) -> dict:
    avatar = get_avatar(key)
    return {"key": avatar.key, "icon": avatar.icon, "name": avatar.name}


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
         "xp": profile.total_xp, "avatar": avatar_dict(profile.avatar_key), "is_you": profile.user_id == user.id}
        for i, (profile, _username) in enumerate(rows)
    ]
    if not any(row["is_you"] for row in board):
        position, _ = leaderboard_position(db, user)
        profile = user.profile
        board.append({"position": position, "name": profile.display_name,
                      "level": progress_for_xp(profile.total_xp).level, "xp": profile.total_xp,
                      "avatar": avatar_dict(profile.avatar_key), "is_you": True})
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


def achievements(db: Session, user: User, streak: int) -> dict:
    badges = db.scalars(select(Badge).order_by(Badge.sort_order)).all()
    earned = {ub.badge_id: ub.earned_at for ub in db.scalars(
        select(UserBadge).where(UserBadge.user_id == user.id))}

    def as_dict(badge: Badge) -> dict:
        progress = None
        if badge.criteria_type == "STREAK_REACHED":
            target = badge.criteria_params_json.get("days", 7)
            progress = {"current": min(streak, target), "target": target}
        return {"code": badge.code, "name": badge.name, "description": badge.description,
                "icon": badge.icon, "rarity": badge.rarity, "xp_reward": badge.xp_reward,
                "earned_at": earned.get(badge.id), "progress": progress}

    earned_list = sorted((as_dict(b) for b in badges if b.id in earned),
                         key=lambda b: b["earned_at"], reverse=True)
    locked = [as_dict(b) for b in badges if b.id not in earned]
    return {"earned_count": len(earned_list), "total": len(badges),
            "recent": earned_list[:4], "next": locked[:3]}


def next_streak_milestone(streak: int) -> dict | None:
    """The next streak bonus the player can reach, e.g. 3 days -> +50 XP."""
    for days, (xp, coins) in sorted(STREAK_MILESTONES.items()):
        if streak < days:
            return {"days": days, "xp": xp, "coins": coins, "remaining": days - streak}
    return None


def build_dashboard(db: Session, user: User) -> dict:
    profile = user.profile
    progress = progress_for_xp(profile.total_xp)
    streak = compute_streak(db, user.id, local_today(profile.timezone))
    position, players = leaderboard_position(db, user)
    badge_info = achievements(db, user, streak)

    return {
        "player": {
            "display_name": profile.display_name,
            "avatar": avatar_dict(profile.avatar_key),
            "level": progress.level,
            "rank_title": progress.rank_title,
            "next_rank_title": progress.next_rank_title,
            "total_xp": profile.total_xp,
            "xp_into_level": progress.xp_into_level,
            "xp_for_next": progress.xp_for_next,
            "level_percent": progress.percent,
            "coins": profile.coins,
            "streak": streak,
            "longest_streak": max(profile.longest_streak, streak),
            "position": position,
            "players": players,
        },
        "next_reward": {
            "level": progress.level + 1 if progress.next_rank_title else None,
            "rank_title": progress.next_rank_title,
            "xp_needed": progress.xp_for_next - progress.xp_into_level if progress.next_rank_title else 0,
            "badge": badge_info["next"][0] if badge_info["next"] else None,
            "streak": next_streak_milestone(streak),
        },
        "academy": academy_service.dashboard_summary(db, user),
        "weekly_xp": weekly_xp(db, user),
        "recent_activity": recent_activity(db, user),
        "achievements": badge_info,
        "leaderboard": leaderboard_preview(db, user),
        "modules": {item.key: {"live": item.is_live, "phase": item.phase,
                               "label": item.label, "url": item.url} for item in NAV_ITEMS},
    }
