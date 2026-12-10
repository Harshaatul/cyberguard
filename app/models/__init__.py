"""
Import every model here.

Alembic and the test setup import `app.models` to discover all tables,
so a model that is not imported here would be invisible to migrations.
"""

from app.models.academy import (
    Chapter, Course, LearningPath, Lesson, LessonStep, Question, Quiz, QuizAttempt,
    UserLessonProgress, UserStepProgress,
)
from app.models.cgos import OsCommandLog, OsMachine, OsSession
from app.models.gamification import ActivityDay, Badge, Notification, UserBadge, XPLedger
from app.models.missions import Mission, MissionStep, UserMission, UserMissionStep
from app.models.ml import MLDataset, ModelVersion
from app.models.system import AuditLog
from app.models.user import Role, User, UserProfile, UserSession

__all__ = [
    "Chapter", "Course", "LearningPath", "Lesson", "LessonStep", "Question", "Quiz", "QuizAttempt",
    "UserLessonProgress", "UserStepProgress",
    "OsCommandLog", "OsMachine", "OsSession",
    "ActivityDay", "AuditLog", "Badge", "Notification", "Role", "User", "UserBadge",
    "UserProfile", "UserSession", "XPLedger",
    "Mission", "MissionStep", "UserMission", "UserMissionStep",
    "MLDataset", "ModelVersion",
]
