"""
CyberGuard Terminal API (the commands themselves travel over the WebSocket /ws/terminal).

| Method | Path                     | What it does                                              |
|--------|--------------------------|-----------------------------------------------------------|
| GET    | /api/terminal/guide      | Field Guide challenges and your progress                    |
| GET    | /api/terminal/commands   | Every command with a one-line summary (quick reference)    |
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.user import User
from app.services import terminal_service

router = APIRouter(prefix="/api/terminal", tags=["terminal"])


@router.get("/guide")
def guide(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return terminal_service.field_guide(db, user)


@router.get("/commands")
def commands(_user: User = Depends(get_current_user)):
    return terminal_service.command_reference()
