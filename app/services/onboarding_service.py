"""
Onboarding: the welcome flow a new player sees once, right after registering.

Finishing it sets the player's avatar and emits "onboarding.completed", which the badge
engine answers with the First Login badge. Calling it twice changes the avatar but can
never pay the reward twice (the ledger forbids it).
"""

from sqlalchemy.orm import Session

import app.gamification.badges  # noqa: F401  (registers the badge rules with the event bus)
from app.gamification.avatars import AVATARS_BY_KEY
from app.gamification.events import emit
from app.gamification.rewards import RewardSummary
from app.models.user import User
from app.services.audit_service import log_action


class OnboardingError(ValueError):
    pass


def complete_onboarding(db: Session, user: User, avatar_key: str, ip: str) -> RewardSummary:
    if avatar_key not in AVATARS_BY_KEY:
        raise OnboardingError("Choose one of the avatars shown.")

    user.profile.avatar_key = avatar_key
    summary = RewardSummary()
    if not user.profile.onboarding_done:
        user.profile.onboarding_done = True
        summary = emit(db, user, "onboarding.completed")
        log_action(db, "onboarding.completed", actor_id=user.id, ip=ip,
                   details={"avatar": avatar_key})
    db.commit()
    return summary
