"""
AI Threat Intelligence API.

| Method | Path             | What it does                                                          |
|--------|------------------|-----------------------------------------------------------------------|
| GET    | /api/ml/model    | The active model: metrics, hard set, baselines, importance, dataset   |
| POST   | /api/ml/analyze  | Classify a payload you type, in a chosen behaviour context            |

The payload sent to /analyze is only measured (lengths, counts of characters and keywords); it is
never executed, stored or shown back as HTML.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.user import Role, User
from app.security.csrf import verify_csrf
from app.security.rate_limit import SlidingWindowLimiter
from app.services import ml_service

router = APIRouter(prefix="/api/ml", tags=["ml"], dependencies=[Depends(verify_csrf)])
analyze_rate = SlidingWindowLimiter(max_events=30, window_seconds=60)


class AnalyzeRequest(BaseModel):
    payload: str = Field(default="", max_length=2000)
    preset: str = Field(default="visitor", max_length=30)


@router.get("/model")
def model(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    view = ml_service.model_view(db, include_versions=user.role == Role.ADMIN)
    view["presets"] = {key: value["label"] for key, value in ml_service.PRESETS.items()}
    return view


@router.post("/analyze")
def analyze(data: AnalyzeRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    key = str(user.id)
    if analyze_rate.is_blocked(key):
        raise HTTPException(429, f"Too many analyses in a minute. Try again in {analyze_rate.retry_after(key)} s.")
    analyze_rate.hit(key)
    try:
        return ml_service.analyze(db, data.payload, data.preset)
    except ml_service.MLError as error:
        raise HTTPException(503, str(error)) from error
