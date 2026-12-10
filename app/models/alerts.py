"""
Security alerts (report FR 3.2.6 Alerting and Response; the Alert entity in section 4.4).

One alert groups the detections of one attack from one source: while the same IP keeps being
flagged for the same attack type, the open alert's count and last-seen time go up instead of
creating thousands of alerts during a flood. A DDoS is DISTRIBUTED by definition, so all its bots
share one alert per simulation ("botnet", with the number of addresses seen): one attack, one alert.

Lifecycle:  new -> acknowledged -> resolved,   and any open alert can be escalated.
Critical alerts are escalated automatically: every administrator gets a notification.
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import User, utcnow


class AlertStatus:
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    OPEN = (NEW, ACKNOWLEDGED)
    ALL = (NEW, ACKNOWLEDGED, RESOLVED)


SEVERITIES = ("Critical", "High", "Medium", "Low")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_open_lookup", "source_ip", "attack_type", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("attack_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    source_ip: Mapped[str] = mapped_column(String(45))               # an address, or "botnet" for a DDoS
    source_count: Mapped[int] = mapped_column(Integer, default=1)    # different addresses seen
    sources_json: Mapped[list] = mapped_column(JSON, default=list)   # up to 200 of them
    attack_type: Mapped[str] = mapped_column(String(20), index=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)
    risk_score: Mapped[int] = mapped_column(Integer)                 # the highest risk seen so far
    count: Mapped[int] = mapped_column(Integer, default=1)          # detections grouped into this alert
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, index=True)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    status: Mapped[str] = mapped_column(String(15), default=AlertStatus.NEW, index=True)
    escalated: Mapped[bool] = mapped_column(Boolean, default=False)
    escalated_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    acknowledged_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    model_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sample_request_id: Mapped[int | None] = mapped_column(ForeignKey("network_data.id", ondelete="SET NULL"), nullable=True)
    recommendations_json: Mapped[list] = mapped_column(JSON, default=list)

    owner: Mapped[User | None] = relationship(foreign_keys=[owner_id])
    acknowledger: Mapped[User | None] = relationship(foreign_keys=[acknowledged_by])
