"""
Badge rules: which event grants which badge.

Each rule is a small function subscribed to an event. More rules are added as modules
arrive (missions in Phase 4, simulations in Phase 6, and so on).
"""

from sqlalchemy.orm import Session

from app.gamification.events import on
from app.gamification.rewards import RewardSummary, grant_badge
from app.models.user import User


@on("onboarding.completed")
def first_login_badge(db: Session, user: User, **_data) -> RewardSummary:
    return grant_badge(db, user, "first-login")
