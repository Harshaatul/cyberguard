"""
Training Academy tables (blueprint sections 4 and 11).

Structure:   learning_paths -> courses -> chapters -> lessons -> lesson_steps
Progress:    user_lesson_progress (one row per user per lesson)
             user_step_progress   (one row per user per completed step)
Self-checks: quizzes -> questions, and quiz_attempts

The CONTENT (titles, explanations, sandboxes) is loaded from JSON files in content/academy/
by app/academy/content.py. The tables only mirror those files, so editing a lesson means
editing its JSON file and restarting the server.
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import utcnow


class LearningPath(Base):
    __tablename__ = "learning_paths"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(60), unique=True)
    title: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    icon: Mapped[str] = mapped_column(String(40), default="shield")
    order: Mapped[int] = mapped_column(Integer, default=0)
    # e.g. {"course": "security-foundations"} - what must be finished first. Empty = open.
    unlock_json: Mapped[dict] = mapped_column(JSON, default=dict)

    courses: Mapped[list["Course"]] = relationship(back_populates="path", order_by="Course.order")


class Course(Base):
    __tablename__ = "courses"

    id: Mapped[int] = mapped_column(primary_key=True)
    path_id: Mapped[int] = mapped_column(ForeignKey("learning_paths.id", ondelete="CASCADE"))
    slug: Mapped[str] = mapped_column(String(80), unique=True)
    title: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    difficulty: Mapped[str] = mapped_column(String(20), default="beginner")
    order: Mapped[int] = mapped_column(Integer, default=0)
    xp_reward: Mapped[int] = mapped_column(Integer, default=200)
    coin_reward: Mapped[int] = mapped_column(Integer, default=50)
    badge_code: Mapped[str | None] = mapped_column(String(60), nullable=True)

    path: Mapped[LearningPath] = relationship(back_populates="courses")
    chapters: Mapped[list["Chapter"]] = relationship(back_populates="course", order_by="Chapter.order")


class Chapter(Base):
    __tablename__ = "chapters"

    id: Mapped[int] = mapped_column(primary_key=True)
    course_id: Mapped[int] = mapped_column(ForeignKey("courses.id", ondelete="CASCADE"))
    slug: Mapped[str] = mapped_column(String(80), unique=True)
    title: Mapped[str] = mapped_column(String(120))
    order: Mapped[int] = mapped_column(Integer, default=0)
    # Lesson titles announced but not written yet; shown as "coming soon", never as fake lessons.
    planned_json: Mapped[list] = mapped_column(JSON, default=list)

    course: Mapped[Course] = relationship(back_populates="chapters")
    lessons: Mapped[list["Lesson"]] = relationship(back_populates="chapter", order_by="Lesson.order")
    quiz: Mapped["Quiz | None"] = relationship(back_populates="chapter", uselist=False)


class Lesson(Base):
    __tablename__ = "lessons"

    id: Mapped[int] = mapped_column(primary_key=True)
    chapter_id: Mapped[int] = mapped_column(ForeignKey("chapters.id", ondelete="CASCADE"))
    slug: Mapped[str] = mapped_column(String(80), unique=True)
    title: Mapped[str] = mapped_column(String(120))
    summary: Mapped[str] = mapped_column(Text, default="")
    difficulty: Mapped[str] = mapped_column(String(20), default="beginner")
    order: Mapped[int] = mapped_column(Integer, default=0)
    est_minutes: Mapped[int] = mapped_column(Integer, default=15)
    xp_reward: Mapped[int] = mapped_column(Integer, default=50)
    coin_reward: Mapped[int] = mapped_column(Integer, default=10)
    content_json: Mapped[dict] = mapped_column(JSON, default=dict)  # objectives, intro

    chapter: Mapped[Chapter] = relationship(back_populates="lessons")
    steps: Mapped[list["LessonStep"]] = relationship(back_populates="lesson", order_by="LessonStep.order")


class LessonStep(Base):
    __tablename__ = "lesson_steps"
    __table_args__ = (UniqueConstraint("lesson_id", "key", name="uq_step_lesson_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    lesson_id: Mapped[int] = mapped_column(ForeignKey("lessons.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(40))  # stable name like "try", used in reward keys
    order: Mapped[int] = mapped_column(Integer, default=0)
    stage: Mapped[str] = mapped_column(String(20))  # story, how, watch, try, detect, defend
    title: Mapped[str] = mapped_column(String(160))
    # What the learner sees: text blocks + the interactive panel. Sent to the browser.
    content_json: Mapped[dict] = mapped_column(JSON, default=dict)
    # How completion is verified: type + secret parameters. NEVER sent to the browser.
    check_type: Mapped[str] = mapped_column(String(30), default="none")
    check_params_json: Mapped[dict] = mapped_column(JSON, default=dict)
    xp_reward: Mapped[int] = mapped_column(Integer, default=0)
    coin_reward: Mapped[int] = mapped_column(Integer, default=0)

    lesson: Mapped[Lesson] = relationship(back_populates="steps")


class UserLessonProgress(Base):
    __tablename__ = "user_lesson_progress"
    __table_args__ = (UniqueConstraint("user_id", "lesson_id", name="uq_user_lesson"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    lesson_id: Mapped[int] = mapped_column(ForeignKey("lessons.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(20), default="in_progress")  # in_progress, completed
    current_step: Mapped[int] = mapped_column(Integer, default=0)  # index for "resume where you stopped"
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class UserStepProgress(Base):
    __tablename__ = "user_step_progress"
    __table_args__ = (UniqueConstraint("user_id", "step_id", name="uq_user_step"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    step_id: Mapped[int] = mapped_column(ForeignKey("lesson_steps.id", ondelete="CASCADE"))
    completed_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class Quiz(Base):
    """An optional chapter self-check. It never blocks progress."""

    __tablename__ = "quizzes"

    id: Mapped[int] = mapped_column(primary_key=True)
    chapter_id: Mapped[int] = mapped_column(ForeignKey("chapters.id", ondelete="CASCADE"), unique=True)
    title: Mapped[str] = mapped_column(String(120))
    pass_mark: Mapped[int] = mapped_column(Integer, default=70)  # percent

    chapter: Mapped[Chapter] = relationship(back_populates="quiz")
    questions: Mapped[list["Question"]] = relationship(back_populates="quiz", order_by="Question.order")


class Question(Base):
    __tablename__ = "questions"
    __table_args__ = (UniqueConstraint("quiz_id", "key", name="uq_question_quiz_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    quiz_id: Mapped[int] = mapped_column(ForeignKey("quizzes.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(40))
    order: Mapped[int] = mapped_column(Integer, default=0)
    type: Mapped[str] = mapped_column(String(20))  # mcq, true_false, scenario
    prompt: Mapped[str] = mapped_column(Text)
    options_json: Mapped[list] = mapped_column(JSON, default=list)
    answer_index: Mapped[int] = mapped_column(Integer)  # never sent to the browser before submitting
    explanation_correct: Mapped[str] = mapped_column(Text, default="")
    explanation_incorrect: Mapped[str] = mapped_column(Text, default="")
    difficulty: Mapped[str] = mapped_column(String(20), default="easy")

    quiz: Mapped[Quiz] = relationship(back_populates="questions")


class QuizAttempt(Base):
    __tablename__ = "quiz_attempts"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    quiz_id: Mapped[int] = mapped_column(ForeignKey("quizzes.id", ondelete="CASCADE"))
    score: Mapped[int] = mapped_column(Integer)  # percent
    passed: Mapped[bool] = mapped_column(Boolean)
    answers_json: Mapped[dict] = mapped_column(JSON, default=dict)
    submitted_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
