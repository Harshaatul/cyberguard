"""
Attack Lab tables (report section 4.4, entities Attack, NetworkData and Detection).

`attack_runs`   one launched simulation: type, parameters (intensity, duration, target, payload),
                status (the report's state machine: configured -> ready -> running <-> paused ->
                completed or terminated) and a summary when it ends.
`network_data`  every HTTP request the practice site received, collected from its access log:
                time, source address, method, page, the user-supplied text, status code, size and
                response time, plus the behaviour context the AI used. `true_label` is the ground
                truth the lab knows because it generated the request; it is NEVER shown to the
                model, only used to score the model afterwards.
`detections`    the AI's verdict on one request: class, confidence, risk 0-100, each model's vote
                and the autoencoder's anomaly score.
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import User, utcnow


class RunStatus:
    CONFIGURED = "configured"
    READY = "ready"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    TERMINATED = "terminated"
    FAILED = "failed"
    ACTIVE = (CONFIGURED, READY, RUNNING, PAUSED)
    FINISHED = (COMPLETED, TERMINATED, FAILED)


class AttackRun(Base):
    __tablename__ = "attack_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    attack_type: Mapped[str] = mapped_column(String(20))      # brute_force, sqli, xss, ddos, normal
    params_json: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default=RunStatus.CONFIGURED, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    sent: Mapped[int] = mapped_column(Integer, default=0)
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)

    user: Mapped[User | None] = relationship()


class NetworkData(Base):
    __tablename__ = "network_data"
    __table_args__ = (Index("ix_network_data_run_ts", "run_id", "ts"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("attack_runs.id", ondelete="CASCADE"), nullable=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    client_ip: Mapped[str] = mapped_column(String(45), index=True)
    method: Mapped[str] = mapped_column(String(8))
    path: Mapped[str] = mapped_column(String(200))
    payload: Mapped[str] = mapped_column(Text, default="")      # the user-supplied values, as the AI reads them
    query: Mapped[str] = mapped_column(Text, default="")        # raw query string, e.g. q=cable
    body: Mapped[str] = mapped_column(Text, default="")         # raw form body, e.g. username=admin&password=...
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[int] = mapped_column(Integer)
    bytes: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    user_agent: Mapped[str | None] = mapped_column(String(200), nullable=True)
    true_label: Mapped[str | None] = mapped_column(String(20), nullable=True)
    context_json: Mapped[dict] = mapped_column(JSON, default=dict)
    processed: Mapped[bool] = mapped_column(Boolean, default=False)

    detection: Mapped["Detection | None"] = relationship(back_populates="request", uselist=False)


class Detection(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(primary_key=True)
    network_data_id: Mapped[int] = mapped_column(ForeignKey("network_data.id", ondelete="CASCADE"), unique=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("attack_runs.id", ondelete="CASCADE"), nullable=True, index=True)
    label: Mapped[str] = mapped_column(String(20), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    risk_score: Mapped[int] = mapped_column(Integer)
    risk: Mapped[str] = mapped_column(String(10))
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    model_version: Mapped[int] = mapped_column(Integer)
    votes_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, index=True)

    request: Mapped[NetworkData] = relationship(back_populates="detection")
