"""
The reward engine: the ONLY code allowed to change a player's XP or coins.

How a reward works (all inside the caller's database transaction):
1. Insert one row into xp_ledger with a source_key such as "lesson:what-is-a-website".
2. If that (user, source_key) already exists, the UNIQUE rule makes the insert fail,
   and we simply return "not granted". That is how duplicate claims are impossible -
   even if someone double-clicks, replays the request, or edits our JavaScript.
3. Update the cached totals on user_profiles, recalculate the level, and create a
   notification for a level-up.

The caller commits. If anything fails before the commit, nothing is saved at all.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.gamification.levels import progress_for_xp
from app.models.gamification import Notification, XPLedger
from app.models.user import User


@dataclass
class RewardSummary:
    """Everything a single action earned, returned to the browser for the reward animation."""

    xp: int = 0
    coins: int = 0
    level_before: int | None = None
    level_after: int | None = None
    rank_title: str | None = None

    @property
    def leveled_up(self) -> bool:
        return (self.level_before is not None and self.level_after is not None
                and self.level_after > self.level_before)

    @property
    def is_empty(self) -> bool:
        return self.xp == 0 and self.coins == 0

    def merge(self, other: "RewardSummary") -> None:
        self.xp += other.xp
        self.coins += other.coins
        if other.level_before is not None and self.level_before is None:
            self.level_before = other.level_before
        if other.level_after is not None:
            self.level_after = other.level_after
            self.rank_title = other.rank_title

    def to_dict(self) -> dict:
        return {
            "xp": self.xp, "coins": self.coins,
            "leveled_up": self.leveled_up, "level": self.level_after, "rank_title": self.rank_title,
        }


def notify(db: Session, user: User, kind: str, title: str, body: str = "", link: str | None = None) -> None:
    db.add(Notification(user_id=user.id, kind=kind, title=title, body=body, link=link))


def award(db: Session, user: User, source_key: str, *, xp: int = 0, coins: int = 0,
          reason: str, now: datetime | None = None) -> RewardSummary:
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

    return summary
