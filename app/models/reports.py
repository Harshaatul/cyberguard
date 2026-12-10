"""
Security reports (report FR 3.2.7; the Report entity in section 4.4).

`reports`           one generated report: its type (daily, weekly, monthly, custom), the period it
                    covers, who it is for, and its content (the numbers, saved once so the same
                    report can be downloaded later as HTML, CSV or PDF and always says the same thing).
`report_schedules`  "make me a weekly report every Monday at 09:00": the server's scheduler
                    generates it and sends a notification when it is ready.
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import User, utcnow

REPORT_KINDS = ("daily", "weekly", "monthly", "custom")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), index=True)
    title: Mapped[str] = mapped_column(String(150))
    period_start: Mapped[datetime] = mapped_column(UTCDateTime())
    period_end: Mapped[datetime] = mapped_column(UTCDateTime())
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    scope: Mapped[str] = mapped_column(String(10), default="own")      # own = my simulations; all = whole system
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("report_schedules.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, index=True)
    content_json: Mapped[dict] = mapped_column(JSON, default=dict)

    owner: Mapped[User | None] = relationship()


class ReportSchedule(Base):
    __tablename__ = "report_schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))          # daily, weekly, monthly
    hour: Mapped[int] = mapped_column(Integer, default=9)  # local time of day, in the owner's time zone
    scope: Mapped[str] = mapped_column(String(10), default="own")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
