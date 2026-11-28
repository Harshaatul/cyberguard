"""
Mission Center API.

| Method | Path                                         | What it does                                        |
|--------|----------------------------------------------|-----------------------------------------------------|
| GET    | /api/missions                                | Story map, today's dailies, this week's weeklies    |
| GET    | /api/missions/daily                          | Just today's three daily missions (Command Center)  |
| GET    | /api/missions/{code}                         | One story mission: briefing, steps, your progress   |
| POST   | /api/missions/{code}/start                   | Accept the mission                                  |
| POST   | /api/missions/{code}/findings/{step_key}     | Report findings; the server checks every answer     |

Answers and terminal checks never leave the server. Terminal steps are completed through the
WebSocket terminal (/ws/terminal?mission=M-002), not through this API.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.user import User
from app.security.csrf import verify_csrf
from app.services import mission_service
from app.services.mission_service import MissionError

router = APIRouter(prefix="/api/missions", tags=["missions"], dependencies=[Depends(verify_csrf)])


class FindingsRequest(BaseModel):
    answers: dict[str, str] = Field(default_factory=dict, max_length=12)


def _call(func, *args):
    try:
        return func(*args)
    except MissionError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error


@router.get("")
def overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return mission_service.overview(db, user)


@router.get("/daily")
def daily(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return mission_service.daily_card(db, user)


@router.get("/{code}")
def mission(code: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    def view():
        summary = mission_service.refresh(db, user)
        db.commit()
        return {"mission": mission_service.mission_view(db, user, code), "reward": summary.to_dict()}
    return _call(view)


@router.post("/{code}/start")
def start(code: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _call(mission_service.start_mission, db, user, code)


@router.post("/{code}/findings/{step_key}")
def findings(code: str, step_key: str, data: FindingsRequest,
             user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    answers = {key[:40]: value[:200] for key, value in data.answers.items()}
    return _call(mission_service.submit_findings, db, user, code, step_key, answers)
