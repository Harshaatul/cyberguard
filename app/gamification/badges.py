"""
Badge rules: which event grants which badge.

Each rule is a small function subscribed to an event. More rules are added as modules
arrive (missions in Phase 4, simulations in Phase 6, and so on).
"""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.gamification.events import on
from app.gamification.rewards import RewardSummary, grant_badge
from app.models.gamification import Badge
from app.models.user import User


@on("onboarding.completed")
def first_login_badge(db: Session, user: User, **_data) -> RewardSummary:
    return grant_badge(db, user, "first-login")


@on("course.completed")
def course_badges(db: Session, user: User, course, **_data) -> RewardSummary:
    """Grant the course's own badge, and Cyber Champion when every course is complete."""
    from app.services.academy_service import completed_lesson_ids, course_is_complete
    from app.models.academy import Course

    summary = RewardSummary()
    if course.badge_code:
        summary.merge(grant_badge(db, user, course.badge_code))
    for badge in db.scalars(select(Badge).where(Badge.criteria_type == "COURSE_COMPLETED")):
        if badge.criteria_params_json.get("course") == course.slug and badge.code != course.badge_code:
            summary.merge(grant_badge(db, user, badge.code))

    done = completed_lesson_ids(db, user)
    courses = list(db.scalars(select(Course)))
    if courses and all(course_is_complete(c, done) for c in courses):
        summary.merge(grant_badge(db, user, "cyber-champion"))
    return summary


@on("quiz.perfect")
def quiz_master(db: Session, user: User, **_data) -> RewardSummary | None:
    from app.models.academy import QuizAttempt

    perfect = db.scalar(select(func.count(func.distinct(QuizAttempt.quiz_id))).where(
        QuizAttempt.user_id == user.id, QuizAttempt.score == 100)) or 0
    badge = db.scalar(select(Badge).where(Badge.code == "quiz-master"))
    needed = badge.criteria_params_json.get("count", 5) if badge else 5
    return grant_badge(db, user, "quiz-master") if perfect >= needed else None
