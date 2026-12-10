"""
Security alerts API (report FR 3.2.6 and the dashboard in section 3.3.1).

| Method | Path                                  | What it does                                               |
|--------|---------------------------------------|------------------------------------------------------------|
| GET    | /api/alerts                           | Search: severity, attack_type, status, q (IP), since, until, page |
| GET    | /api/alerts/dashboard?minutes=60      | Key metrics, attack timeline, risk distribution, system status |
| GET    | /api/alerts/{id}                      | One alert with the request that triggered it               |
| POST   | /api/alerts/{id}/acknowledge, /escalate, /resolve, /note | Respond (with an optional note)       |
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import client_ip, get_current_user
from app.models.user import User
from app.security.csrf import verify_csrf
from app.services import alert_service

router = APIRouter(prefix="/api/alerts", tags=["alerts"], dependencies=[Depends(verify_csrf)])


class ActionRequest(BaseModel):
    note: str = Field(default="", max_length=500)


@router.get("")
def search(severity: str | None = None, attack_type: str | None = None, status: str | None = None,
           q: str | None = None, since: datetime | None = None, until: datetime | None = None, page: int = 1,
           user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return alert_service.search(db, user, severity, attack_type, status, q, since, until, page)


@router.get("/dashboard")
def dashboard(minutes: int = 60, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return alert_service.dashboard(db, user, max(5, min(minutes, 24 * 60)))


@router.get("/{alert_id}")
def detail(alert_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return alert_service.detail(db, user, alert_id)
    except alert_service.AlertError as error:
        raise HTTPException(error.status, error.message) from error


@router.post("/{alert_id}/{action}")
def act(alert_id: int, action: str, data: ActionRequest, request: Request, user: User = Depends(get_current_user),
        db: Session = Depends(get_db)):
    if action not in ("acknowledge", "escalate", "resolve", "note"):
        raise HTTPException(404, "Unknown action.")
    try:
        return alert_service.act(db, user, alert_id, action, data.note.strip(), client_ip(request))
    except alert_service.AlertError as error:
        raise HTTPException(error.status, error.message) from error
