"""
Mission Center tables (blueprint section 7).

missions            - every mission: 7 story missions (M-001 ...), the daily pool (D-...) and the
                      weekly pool (W-...). Loaded from content/missions/missions.json at startup.
mission_steps       - the objectives of a mission. A step never contains code: it stores a
                      criteria type ("LESSON_COMPLETED", "FINDINGS", ...) and its parameters.
user_missions       - one row each time a player takes a mission. period_key is "once" for story
                      missions, the date for dailies ("2026-11-28") and the ISO week for weeklies
                      ("2026-W48"). UNIQUE (user, mission, period_key) means a daily can be done
                      again tomorrow, but never twice today.
user_mission_steps  - progress on each step of a user_mission (count so far, when it was done).
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import utcnow


class Mission(Base):
    __tablename__ = "missions"

    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(String(30), unique=True)       # M-002, D-LESSON, W-PERFECT
    cadence: Mapped[str] = mapped_column(String(10))                  # story, daily, weekly
    title: Mapped[str] = mapped_column(String(120))
    difficulty: Mapped[str] = mapped_column(String(20), default="beginner")
    icon: Mapped[str] = mapped_column(String(40), default="target")
    order: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    # Story, debrief, terminal settings ... everything the pages show. Never answers.
    content_json: Mapped[dict] = mapped_column(JSON, default=dict)
    requires_json: Mapped[list] = mapped_column(JSON, default=list)   # codes of missions needed first
    xp_reward: Mapped[int] = mapped_column(Integer, default=0)
    coin_reward: Mapped[int] = mapped_column(Integer, default=0)
    active: Mapped[bool] = mapped_column(Boolean, default=True)       # False when removed from the JSON

    steps: Mapped[list["MissionStep"]] = relationship(
        back_populates="mission", order_by="MissionStep.order", cascade="all, delete-orphan")


class MissionStep(Base):
    __tablename__ = "mission_steps"
    __table_args__ = (UniqueConstraint("mission_id", "key", name="uq_mission_step_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    mission_id: Mapped[int] = mapped_column(ForeignKey("missions.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(40))
    order: Mapped[int] = mapped_column(Integer, default=0)
    title: Mapped[str] = mapped_column(String(160))
    instruction: Mapped[str] = mapped_column(Text, default="")
    criteria_type: Mapped[str] = mapped_column(String(40))
    criteria_params_json: Mapped[dict] = mapped_column(JSON, default=dict)  # server only: may hold answers
    target_count: Mapped[int] = mapped_column(Integer, default=1)

    mission: Mapped[Mission] = relationship(back_populates="steps")


class UserMission(Base):
    __tablename__ = "user_missions"
    __table_args__ = (
        UniqueConstraint("user_id", "mission_id", "period_key", name="uq_user_mission_period"),
        Index("ix_user_missions_user_status", "user_id", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    mission_id: Mapped[int] = mapped_column(ForeignKey("missions.id", ondelete="CASCADE"))
    period_key: Mapped[str] = mapped_column(String(20), default="once")
    status: Mapped[str] = mapped_column(String(20), default="active")  # active, completed
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    mission: Mapped[Mission] = relationship()
    steps: Mapped[list["UserMissionStep"]] = relationship(cascade="all, delete-orphan")


class UserMissionStep(Base):
    __tablename__ = "user_mission_steps"
    __table_args__ = (UniqueConstraint("user_mission_id", "step_id", name="uq_user_mission_step"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_mission_id: Mapped[int] = mapped_column(ForeignKey("user_missions.id", ondelete="CASCADE"))
    step_id: Mapped[int] = mapped_column(ForeignKey("mission_steps.id", ondelete="CASCADE"))
    progress_count: Mapped[int] = mapped_column(Integer, default=0)
    attempts: Mapped[int] = mapped_column(Integer, default=0)        # findings submitted (right or wrong)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
