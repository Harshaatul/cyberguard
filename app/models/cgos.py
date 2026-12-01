"""
CyberGuard Terminal tables (blueprint section 11).

os_machines     - the practice machines (filesystem image + lab network), loaded from
                  content/cgos/machines/*.json at startup.
os_sessions     - one terminal per learner per place (the free lab, or one lesson): the
                  current folder and the learner's own file changes (the "overlay").
os_command_log  - every command line typed, with its exit code. Powers `history`,
                  the Command Line Cadet badge, and an audit trail.
"""

from datetime import datetime

from sqlalchemy import JSON, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import utcnow


class OsMachine(Base):
    __tablename__ = "os_machines"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(60), unique=True)
    hostname: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(120))
    # Files, user account, processes and welcome text. Never changed by learners.
    image_json: Mapped[dict] = mapped_column(JSON, default=dict)
    network_json: Mapped[dict] = mapped_column(JSON, default=dict)
    # A fingerprint of the content file, so the server knows when the image was edited.
    version: Mapped[str] = mapped_column(String(32))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, onupdate=utcnow)


class OsSession(Base):
    __tablename__ = "os_sessions"
    __table_args__ = (UniqueConstraint("user_id", "machine_id", "scope", name="uq_os_session_scope"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    machine_id: Mapped[int] = mapped_column(ForeignKey("os_machines.id", ondelete="CASCADE"))
    # "lab" for the free CyberGuard Terminal page, "lesson:<slug>" for a terminal inside a lesson.
    scope: Mapped[str] = mapped_column(String(100), default="lab")
    cwd: Mapped[str] = mapped_column(String(512))
    prev_cwd: Mapped[str | None] = mapped_column(String(512), nullable=True)  # for `cd -`
    # path -> file/folder (created or changed) or null (deleted). Limited to 1 MB.
    overlay_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, onupdate=utcnow)

    machine: Mapped[OsMachine] = relationship()


class OsCommandLog(Base):
    __tablename__ = "os_command_log"
    __table_args__ = (Index("ix_os_command_log_session", "session_id", "id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("os_sessions.id", ondelete="CASCADE"))
    command: Mapped[str] = mapped_column(String(512))
    exit_code: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
