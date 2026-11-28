"""
The reward engine: the ONLY code allowed to change a player's XP or coins.

How a reward works (all inside the caller's database transaction):
1. Insert one row into xp_ledger with a source_key such as "badge:first-login".
2. If that (user, source_key) already exists, the UNIQUE rule makes the insert fail,
   and we simply return "not granted". That is how duplicate claims are impossible -
   even if someone double-clicks, replays the request, or edits our JavaScript.
3. Update the cached totals on user_profiles, recalculate the level, record today's
   activity (for streaks), and create notifications for level-ups.

The caller commits. If anything fails before the commit, nothing is saved at all.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.gamification.clock import local_today
from app.gamification.levels import progress_for_xp
from app.models.gamification import ActivityDay, Badge, Notification, UserBadge, XPLedger
from app.models.user import User

# Streak milestones: days -> (xp, coins). Blueprint section 6.
STREAK_MILESTONES = {3: (50, 10), 7: (150, 30), 14: (300, 60), 30: (600, 120)}


@dataclass
class RewardSummary:
    """Everything a single action earned, returned to the browser for the reward animation."""

    xp: int = 0
    coins: int = 0
    badges: list[dict] = field(default_factory=list)
    missions: list[dict] = field(default_factory=list)   # missions completed by this action
    level_before: int | None = None
    level_after: int | None = None
    rank_title: str | None = None

    @property
    def leveled_up(self) -> bool:
        return (self.level_before is not None and self.level_after is not None
                and self.level_after > self.level_before)

    @property
    def is_empty(self) -> bool:
        return self.xp == 0 and self.coins == 0 and not self.badges

    def merge(self, other: "RewardSummary") -> None:
        self.xp += other.xp
        self.coins += other.coins
        self.badges.extend(other.badges)
        self.missions.extend(other.missions)
        if other.level_before is not None and self.level_before is None:
            self.level_before = other.level_before
        if other.level_after is not None:
            self.level_after = other.level_after
            self.rank_title = other.rank_title

    def to_dict(self) -> dict:
        return {
            "xp": self.xp, "coins": self.coins, "badges": self.badges, "missions": self.missions,
            "leveled_up": self.leveled_up, "level": self.level_after, "rank_title": self.rank_title,
        }


def notify(db: Session, user: User, kind: str, title: str, body: str = "", link: str | None = None) -> None:
    db.add(Notification(user_id=user.id, kind=kind, title=title, body=body, link=link))


def award(db: Session, user: User, source_key: str, *, xp: int = 0, coins: int = 0,
          reason: str, now: datetime | None = None, track_activity: bool = True) -> RewardSummary:
    """Give XP/coins once per (user, source_key). Returns an empty summary if already given."""
    if xp < 0:
        raise ValueError("XP can never be taken away.")

    try:
        # A SAVEPOINT: if this one insert breaks the UNIQUE rule, only it is undone,
        # not the rest of the caller's transaction.
        with db.begin_nested():
            db.add(XPLedger(user_id=user.id, source_key=source_key, xp=xp, coins=coins,
                            reason=reason[:200], created_at=now or datetime.now(timezone.utc)))
            db.flush()
    except IntegrityError:
        return RewardSummary()  # already claimed

    profile = user.profile
    before = progress_for_xp(profile.total_xp)
    profile.total_xp += xp
    profile.coins += coins
    after = progress_for_xp(profile.total_xp)
    profile.level = after.level

    summary = RewardSummary(xp=xp, coins=coins, level_before=before.level,
                            level_after=after.level, rank_title=after.rank_title)

    if after.level > before.level:
        notify(db, user, "level_up", f"Level {after.level} reached",
               f"You are now a {after.rank_title}.", "/")

    if track_activity and xp > 0:
        summary.merge(record_activity(db, user, now))
    return summary


def record_activity(db: Session, user: User, now: datetime | None = None) -> RewardSummary:
    """Mark today as an active day, update the streak, and pay streak milestones."""
    profile = user.profile
    today = local_today(profile.timezone, now)

    exists = db.scalar(select(ActivityDay.id).where(
        ActivityDay.user_id == user.id, ActivityDay.day == today))
    if exists is None:
        try:
            with db.begin_nested():
                db.add(ActivityDay(user_id=user.id, day=today))
                db.flush()
        except IntegrityError:
            pass  # another request recorded today at the same moment

    streak = compute_streak(db, user.id, today)
    profile.current_streak = streak
    profile.longest_streak = max(profile.longest_streak, streak)

    summary = RewardSummary()
    for days, (xp, coins) in STREAK_MILESTONES.items():
        if streak >= days:
            summary.merge(award(db, user, f"streak:{days}", xp=xp, coins=coins,
                                reason=f"{days}-day streak", now=now, track_activity=False))
    if streak >= 7:
        summary.merge(grant_badge(db, user, "seven-day-streak", now=now))
    return summary


def compute_streak(db: Session, user_id: int, today) -> int:
    """Count consecutive active days ending today (or yesterday, if today is not done yet)."""
    days = set(db.scalars(select(ActivityDay.day).where(
        ActivityDay.user_id == user_id, ActivityDay.day >= today - timedelta(days=400))))
    cursor = today if today in days else today - timedelta(days=1)
    streak = 0
    while cursor in days:
        streak += 1
        cursor -= timedelta(days=1)
    return streak


def grant_badge(db: Session, user: User, code: str, now: datetime | None = None) -> RewardSummary:
    """Give a badge once, plus its XP and coin reward."""
    badge = db.scalar(select(Badge).where(Badge.code == code))
    if badge is None:
        return RewardSummary()
    try:
        with db.begin_nested():
            db.add(UserBadge(user_id=user.id, badge_id=badge.id,
                             earned_at=now or datetime.now(timezone.utc)))
            db.flush()
    except IntegrityError:
        return RewardSummary()  # already earned

    notify(db, user, "badge", f"Badge earned: {badge.name}", badge.description, "/")
    summary = award(db, user, f"badge:{code}", xp=badge.xp_reward, coins=badge.coin_reward,
                    reason=f"Badge earned: {badge.name}", now=now)
    summary.badges.append({"code": badge.code, "name": badge.name, "icon": badge.icon,
                           "rarity": badge.rarity, "description": badge.description})
    return summary
