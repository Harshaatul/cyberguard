"""Read-only helpers that turn database users into API responses."""

from app.gamification.levels import progress_for_xp
from app.models.user import User
from app.schemas.auth import ProfileOut, UserOut


def to_user_out(user: User) -> UserOut:
    """Combine the user, their profile and their level progress into one response."""
    profile = user.profile
    progress = progress_for_xp(profile.total_xp)
    return UserOut(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        must_change_password=user.must_change_password,
        created_at=user.created_at,
        profile=ProfileOut(
            display_name=profile.display_name,
            avatar_key=profile.avatar_key,
            level=progress.level,
            rank_title=progress.rank_title,
            total_xp=profile.total_xp,
            xp_into_level=progress.xp_into_level,
            xp_for_next=progress.xp_for_next,
            level_percent=progress.percent,
            coins=profile.coins,
            current_streak=profile.current_streak,
            onboarding_done=profile.onboarding_done,
        ),
    )
