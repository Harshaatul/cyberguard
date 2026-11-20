"""
Import every model here.

Alembic and the test setup import `app.models` to discover all tables,
so a model that is not imported here would be invisible to migrations.
"""

from app.models.gamification import ActivityDay, Badge, Notification, UserBadge, XPLedger
from app.models.system import AuditLog
from app.models.user import Role, User, UserProfile

__all__ = [
    "ActivityDay", "AuditLog", "Badge", "Notification", "Role", "User", "UserBadge",
    "UserProfile", "XPLedger",
]
