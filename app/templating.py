"""
The shared Jinja2 template engine, plus a helper that adds the data every page needs
(logged-in user, level progress, sidebar menu, unread notifications).
"""

import hashlib

from fastapi import Request
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import object_session

from app.config import BASE_DIR
from app.gamification.levels import progress_for_xp
from app.models.gamification import Notification
from app.models.user import User
from app.navigation import nav_for

templates = Jinja2Templates(directory=BASE_DIR / "app" / "templates")


def _asset_version() -> str:
    """A short fingerprint of every JS and CSS file. It changes whenever one of them changes."""
    digest = hashlib.sha1()
    static = BASE_DIR / "app" / "static"
    for path in sorted(static.rglob("*")):
        if path.is_file() and path.suffix in (".js", ".css"):
            digest.update(path.relative_to(static).as_posix().encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:10]


ASSET_VERSION = _asset_version()
# In templates:  <script src="{{ static }}/js/pages/dashboard.js">
templates.env.globals["static"] = f"/static/v-{ASSET_VERSION}"


def _unread_count(user: User) -> int:
    db = object_session(user)
    if db is None:
        return 0
    return db.scalar(select(func.count()).select_from(Notification).where(
        Notification.user_id == user.id, Notification.read_at.is_(None))) or 0


def render(request: Request, template: str, *, user: User | None = None, active: str = "",
           status_code: int = 200, **context):
    base = {"user": user, "active": active, "nav": nav_for(bool(user and user.is_admin))}
    if user is not None:
        base["progress"] = progress_for_xp(user.profile.total_xp)
        base["unread_notifications"] = _unread_count(user)
        db = object_session(user)
        if user.is_admin and db is not None:
            from app.services import settings_service
            base["maintenance_on"] = bool(settings_service.get(db, "maintenance_mode"))
    base.update(context)
    return templates.TemplateResponse(request, template, base, status_code=status_code)
