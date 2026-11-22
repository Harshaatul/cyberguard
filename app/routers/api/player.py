"""
Player API: dashboard data, onboarding and notifications.

| Method | Path                               | What it does                                  |
|--------|------------------------------------|-----------------------------------------------|
| GET    | /api/dashboard                     | All Command Center data for the logged-in user |
| GET    | /api/hud                           | Level, XP, coins and streak for the top bar    |
| POST   | /api/onboarding/complete           | Choose avatar, finish onboarding, earn badge   |
| GET    | /api/notifications                 | Latest notifications + unread count            |
| POST   | /api/notifications/read-all        | Mark every notification as read                |

Note there is NO endpoint like "add XP". Rewards are only ever given by the server,
as a side effect of something the player really did.
"""

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.gamification.levels import progress_for_xp
from app.dependencies import client_ip, get_current_user
from app.models.user import User
from app.security.csrf import verify_csrf
from app.services import dashboard_service, notification_service, onboarding_service
from app.services.user_service import to_user_out

router = APIRouter(prefix="/api", tags=["player"], dependencies=[Depends(verify_csrf)])


class OnboardingRequest(BaseModel):
    avatar_key: str = Field(..., max_length=40)


@router.get("/dashboard")
def dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return dashboard_service.build_dashboard(db, user)


@router.get("/hud")
def hud(user: User = Depends(get_current_user)):
    """The numbers in the top bar, so pages can refresh them after a reward."""
    progress = progress_for_xp(user.profile.total_xp)
    return {"level": progress.level, "rank_title": progress.rank_title, "xp_into_level": progress.xp_into_level,
            "xp_for_next": progress.xp_for_next, "percent": progress.percent, "coins": user.profile.coins,
            "streak": user.profile.current_streak}


@router.post("/onboarding/complete")
def complete_onboarding(data: OnboardingRequest, request: Request,
                        user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        summary = onboarding_service.complete_onboarding(db, user, data.avatar_key, client_ip(request))
    except onboarding_service.OnboardingError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return {"reward": summary.to_dict(), "user": to_user_out(user)}


@router.get("/notifications")
def notifications(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return notification_service.list_notifications(db, user)


@router.post("/notifications/read-all")
def read_all(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {"marked": notification_service.mark_all_read(db, user)}
