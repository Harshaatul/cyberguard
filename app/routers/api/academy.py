"""
Training Academy API.

| Method | Path                                         | What it does                                   |
|--------|----------------------------------------------|------------------------------------------------|
| GET    | /api/academy/paths                           | All paths, courses, lessons + your progress     |
| GET    | /api/academy/lessons/{slug}                  | One lesson's steps (never the answers)          |
| POST   | /api/academy/lessons/{slug}/position         | Remember which step you are on                  |
| POST   | /api/academy/steps/{id}/done                 | Finish a reading or replay step                 |
| POST   | /api/academy/steps/{id}/run                  | Run the step's sandbox; server checks the goal  |
| POST   | /api/academy/steps/{id}/submit               | Submit a sort or IP-block exercise              |
| GET    | /api/academy/quizzes/{chapter}               | An optional chapter self-check (no answers)     |
| POST   | /api/academy/quizzes/{chapter}               | Submit answers; server marks them               |
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.user import User
from app.security.csrf import verify_csrf
from app.services import academy_service as academy
from app.services.academy_service import AcademyError

router = APIRouter(prefix="/api/academy", tags=["academy"], dependencies=[Depends(verify_csrf)])


class PositionRequest(BaseModel):
    step_index: int = Field(..., ge=0, le=50)


class RunRequest(BaseModel):
    inputs: dict = Field(default_factory=dict)


class SubmitRequest(BaseModel):
    answer: dict | str


class QuizRequest(BaseModel):
    answers: dict[str, int]


def _call(func, *args):
    try:
        return func(*args)
    except AcademyError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error


@router.get("/paths")
def paths(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return academy.catalogue(db, user)


@router.get("/lessons/{slug}")
def lesson(slug: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _call(academy.lesson_view, db, user, slug)


@router.post("/lessons/{slug}/position")
def position(slug: str, data: PositionRequest, user: User = Depends(get_current_user),
             db: Session = Depends(get_db)):
    _call(academy.save_position, db, user, slug, data.step_index)
    return {"saved": True}


@router.post("/steps/{step_id}/done")
def step_done(step_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _call(academy.mark_step_done, db, user, step_id)


@router.post("/steps/{step_id}/run")
def step_run(step_id: int, data: RunRequest, user: User = Depends(get_current_user),
             db: Session = Depends(get_db)):
    return _call(academy.run_sandbox, db, user, step_id, data.inputs)


@router.post("/steps/{step_id}/submit")
def step_submit(step_id: int, data: SubmitRequest, user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    return _call(academy.submit_step, db, user, step_id, data.answer)


@router.get("/quizzes/{chapter_slug}")
def quiz(chapter_slug: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _call(academy.quiz_view, db, user, chapter_slug)


@router.post("/quizzes/{chapter_slug}")
def quiz_submit(chapter_slug: str, data: QuizRequest, user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    return _call(academy.submit_quiz, db, user, chapter_slug, data.answers)
