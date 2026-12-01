"""
Machine learning tables (blueprint section 8).

ml_datasets     - every dataset build: its fingerprint, row counts, sources with licences and SHA-256
                  hashes. A dataset must be APPROVED (by an admin, from the command line for now)
                  before any model can be trained on it.
model_versions  - every trained model: parameters, metrics, confusion matrix, feature importance,
                  the file it was saved to (with its hash). Exactly one version is active at a time.
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime
from app.models.user import utcnow


class MLDataset(Base):
    __tablename__ = "ml_datasets"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)   # hash of the processed files
    manifest_json: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending, approved
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    approved_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(primary_key=True)
    version: Mapped[int] = mapped_column(Integer, unique=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("ml_datasets.id"))
    trained_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    params_json: Mapped[dict] = mapped_column(JSON, default=dict)
    metrics_json: Mapped[dict] = mapped_column(JSON, default=dict)        # test, hard set, baselines, calibration
    feature_importance_json: Mapped[list] = mapped_column(JSON, default=list)
    file_path: Mapped[str] = mapped_column(String(255))
    file_sha256: Mapped[str] = mapped_column(String(64))
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)

    dataset: Mapped[MLDataset] = relationship()
