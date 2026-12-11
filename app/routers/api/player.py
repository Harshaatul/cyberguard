"""
Player API: dashboard data and notifications.

| Method | Path                               | What it does                                  |
|--------|------------------------------------|-----------------------------------------------|
| GET    | /api/dashboard                     | All Command Center data for the logged-in user |
| GET    | /api/hud                           | Level, XP and coins for the top bar            |
| GET    | /api/notifications                 | Latest notifications + unread count            |
| POST   | /api/notifications/read-all        | Mark every notification as read                |

Note there is NO endpoint like "add XP". Rewards are only ever given by the server,
as a side effect of something the player really did.
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.gamification.levels import progress_for_xp
from app.dependencies import get_current_user
from app.models.user import User
from app.security.csrf import verify_csrf
from app.services import dashboard_service, notification_service

router = APIRouter(prefix="/api", tags=["player"], dependencies=[Depends(verify_csrf)])


@router.get("/dashboard")
def dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return dashboard_service.build_dashboard(db, user)


@router.get("/hud")
def hud(user: User = Depends(get_current_user)):
    """The numbers in the top bar, so pages can refresh them after a reward."""
    progress = progress_for_xp(user.profile.total_xp)
    return {"level": progress.level, "rank_title": progress.rank_title, "xp_into_level": progress.xp_into_level,
            "xp_for_next": progress.xp_for_next, "percent": progress.percent, "coins": user.profile.coins}


@router.get("/notifications")
def notifications(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return notification_service.list_notifications(db, user)


@router.post("/notifications/read-all")
def read_all(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {"marked": notification_service.mark_all_read(db, user)}
