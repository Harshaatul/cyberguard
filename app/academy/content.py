"""
Load Training Academy content from JSON files into the database.

content/academy/catalogue.json      paths -> course -> chapters (lesson order, unlock rules)
content/academy/lessons/<slug>.json one file per lesson, with its six steps
content/academy/quizzes/<slug>.json one optional self-check per chapter

Runs at every server start (like the badges). It is safe to run repeatedly:
rows are matched by their slug/key and updated in place, so learners' progress is kept.
If a file has a mistake, a ContentError explains which file and what is wrong.
"""

import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.academy.sandboxes import SANDBOXES
from app.cgos.checks import validate as validate_command_check
from app.config import BASE_DIR
from app.models.academy import (
    Chapter, Course, LearningPath, Lesson, LessonStep, Question, Quiz,
)

ACADEMY_DIR = BASE_DIR / "content" / "academy"
STAGES = ("story", "how", "watch", "try", "detect", "defend")
CHECK_TYPES = {"none", "replay_watched", "sandbox_result", "sort", "ip_block", "command_output"}
PANEL_TYPES = {"replay", "sandbox", "sort", "log_hunt", "terminal"}


class ContentError(ValueError):
    pass


def _read(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ContentError(f"Missing content file: {path.relative_to(BASE_DIR)}") from exc
    except json.JSONDecodeError as exc:
        raise ContentError(f"{path.relative_to(BASE_DIR)} is not valid JSON: {exc}") from exc


def _validate_step(lesson_slug: str, step: dict) -> None:
    where = f"lesson '{lesson_slug}', step '{step.get('key')}'"
    for field in ("key", "stage", "title"):
        if not step.get(field):
            raise ContentError(f"{where}: missing '{field}'")
    if step["stage"] not in STAGES:
        raise ContentError(f"{where}: unknown stage '{step['stage']}'")
    check = step.get("check", {"type": "none"})
    if check.get("type") not in CHECK_TYPES:
        raise ContentError(f"{where}: unknown check type '{check.get('type')}'")
    panel = step.get("panel")
    if panel:
        if panel.get("type") not in PANEL_TYPES:
            raise ContentError(f"{where}: unknown panel type '{panel.get('type')}'")
        if panel["type"] == "sandbox" and panel.get("sandbox") not in SANDBOXES:
            raise ContentError(f"{where}: unknown sandbox '{panel.get('sandbox')}'")
    if check.get("type") == "sandbox_result" and not (panel and panel.get("type") == "sandbox"):
        raise ContentError(f"{where}: sandbox_result check needs a sandbox panel")
    if check.get("type") == "command_output":
        if not (panel and panel.get("type") == "terminal"):
            raise ContentError(f"{where}: command_output check needs a terminal panel")
        try:
            validate_command_check(check, where)
        except ValueError as error:
            raise ContentError(str(error)) from error


def _upsert(db: Session, model, lookup: dict, values: dict):
    row = db.scalar(select(model).filter_by(**lookup))
    if row is None:
        row = model(**lookup)
        db.add(row)
    for name, value in values.items():
        setattr(row, name, value)
    return row


def _sync_lesson(db: Session, chapter: Chapter, order: int, slug: str) -> None:
    data = _read(ACADEMY_DIR / "lessons" / f"{slug}.json")
    lesson = _upsert(db, Lesson, {"slug": slug}, {
        "chapter": chapter, "title": data["title"], "summary": data.get("summary", ""),
        "difficulty": data.get("difficulty", "beginner"), "order": order,
        "est_minutes": data.get("est_minutes", 15), "xp_reward": data.get("xp_reward", 50),
        "coin_reward": data.get("coin_reward", 10),
        "content_json": {"objectives": data.get("objectives", []), "intro": data.get("intro", "")},
    })
    db.flush()

    keys = []
    for index, step in enumerate(data["steps"]):
        _validate_step(slug, step)
        check = dict(step.get("check", {"type": "none"}))
        check_type = check.pop("type")
        keys.append(step["key"])
        _upsert(db, LessonStep, {"lesson_id": lesson.id, "key": step["key"]}, {
            "order": index, "stage": step["stage"], "title": step["title"],
            "content_json": {"blocks": step.get("blocks", []), "panel": step.get("panel")},
            "check_type": check_type, "check_params_json": check,
            "xp_reward": step.get("xp", 0 if check_type == "none" else 10),
            "coin_reward": step.get("coins", 0),
        })
    # Remove steps that were deleted from the JSON file.
    for old in db.scalars(select(LessonStep).where(LessonStep.lesson_id == lesson.id)):
        if old.key not in keys:
            db.delete(old)


def _sync_quiz(db: Session, chapter: Chapter, slug: str) -> None:
    data = _read(ACADEMY_DIR / "quizzes" / f"{slug}.json")
    quiz = _upsert(db, Quiz, {"chapter_id": chapter.id},
                   {"title": data["title"], "pass_mark": data.get("pass_mark", 70)})
    db.flush()
    for index, q in enumerate(data["questions"]):
        if not 0 <= q["answer"] < len(q["options"]):
            raise ContentError(f"quiz '{slug}', question '{q['key']}': answer index out of range")
        _upsert(db, Question, {"quiz_id": quiz.id, "key": q["key"]}, {
            "order": index, "type": q.get("type", "mcq"), "prompt": q["prompt"],
            "options_json": q["options"], "answer_index": q["answer"],
            "explanation_correct": q.get("explanation_correct", ""),
            "explanation_incorrect": q.get("explanation_incorrect", ""),
            "difficulty": q.get("difficulty", "easy"),
        })


def sync_academy(db: Session) -> dict:
    catalogue = _read(ACADEMY_DIR / "catalogue.json")
    counts = {"paths": 0, "lessons": 0, "quizzes": 0}
    for p_order, p in enumerate(catalogue["paths"]):
        path = _upsert(db, LearningPath, {"slug": p["slug"]}, {
            "title": p["title"], "description": p.get("description", ""), "icon": p.get("icon", "shield"),
            "order": p_order, "unlock_json": p.get("unlock") or {},
        })
        c = p["course"]
        course = _upsert(db, Course, {"slug": c["slug"]}, {
            "path": path, "title": c["title"], "description": c.get("description", ""),
            "difficulty": c.get("difficulty", "beginner"), "order": 0,
            "xp_reward": c.get("xp_reward", 200), "coin_reward": c.get("coin_reward", 50),
            "badge_code": c.get("badge"),
        })
        db.flush()
        counts["paths"] += 1
        for ch_order, ch in enumerate(c["chapters"]):
            chapter = _upsert(db, Chapter, {"slug": ch["slug"]}, {
                "course": course, "title": ch["title"], "order": ch_order,
                "planned_json": ch.get("planned", []),
            })
            db.flush()
            for l_order, lesson_slug in enumerate(ch.get("lessons", [])):
                _sync_lesson(db, chapter, l_order, lesson_slug)
                counts["lessons"] += 1
            if ch.get("quiz"):
                _sync_quiz(db, chapter, ch["quiz"])
                counts["quizzes"] += 1
    db.commit()
    return counts


if __name__ == "__main__":
    from app.database import SessionLocal

    with SessionLocal() as session:
        print("Academy synced:", sync_academy(session))
