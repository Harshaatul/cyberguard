"""
Load the Mission Center from content/missions/missions.json into the database.

Runs at every server start, after the academy and the badges (missions point at lessons,
quizzes and badges, so those must exist first). Safe to run repeatedly: missions are matched
by code and steps by key, so players' progress is kept. A mistake in the file raises a
ContentError that names the mission and step.

A mission step never contains code. It names a criteria type and its parameters:

  Story missions (fact-based, counted once the mission is started)
    LESSON_COMPLETED {lesson}            a lesson is completed
    STEP_COMPLETED   {lesson, step}      one step of a lesson is completed (e.g. a sandbox)
    QUIZ_PASSED      {chapter, min_score}
    CHALLENGE_SOLVED {challenge}         a CyberGuard Terminal Field Guide challenge
    AVATAR_CHOSEN    {}
    COMMAND_OUTPUT   {check, hints, success_text}   run in the mission's own terminal
    FINDINGS         {fields, success_text}         the player reports what they found

  Daily and weekly missions (count facts inside the period: today, or this week)
    COUNT_LESSONS, COUNT_STEPS, COUNT_SANDBOX_WINS, COUNT_QUIZ_PASSES {min_score},
    COUNT_PERFECT_QUIZZES, COUNT_COMMANDS, COUNT_CHALLENGES, COUNT_STORY_MISSIONS, COUNT_ACTIVE_DAYS
"""

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.academy.content import ContentError
from app.cgos.challenges import load_guide
from app.cgos.checks import validate as validate_command_check
from app.config import BASE_DIR
from app.models.academy import Chapter, Lesson, LessonStep, Quiz
from app.models.gamification import Badge
from app.models.missions import Mission, MissionStep

MISSIONS_FILE = BASE_DIR / "content" / "missions" / "missions.json"

CADENCES = ("story", "daily", "weekly")
STORY_TYPES = {"LESSON_COMPLETED", "STEP_COMPLETED", "QUIZ_PASSED", "CHALLENGE_SOLVED", "AVATAR_CHOSEN",
               "COMMAND_OUTPUT", "FINDINGS"}
COUNT_TYPES = {"COUNT_LESSONS", "COUNT_STEPS", "COUNT_SANDBOX_WINS", "COUNT_QUIZ_PASSES",
               "COUNT_PERFECT_QUIZZES", "COUNT_COMMANDS", "COUNT_CHALLENGES", "COUNT_STORY_MISSIONS",
               "COUNT_ACTIVE_DAYS"}
NEEDS = {None, "incomplete_lessons", "incomplete_steps", "incomplete_sandbox_steps", "unsolved_challenges",
         "open_story_missions"}
FIELD_TYPES = {"text", "number", "choice"}


def read_file() -> dict:
    try:
        return json.loads(MISSIONS_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ContentError("Missing content file: content/missions/missions.json") from exc
    except json.JSONDecodeError as exc:
        raise ContentError(f"content/missions/missions.json is not valid JSON: {exc}") from exc


def _validate_field(where: str, field: dict) -> None:
    for name in ("key", "label", "type"):
        if not field.get(name):
            raise ContentError(f"{where}: a finding field is missing '{name}'")
    kind = field["type"]
    if kind not in FIELD_TYPES:
        raise ContentError(f"{where}: unknown field type '{kind}'")
    if kind == "text" and not field.get("accept"):
        raise ContentError(f"{where}: text field '{field['key']}' needs an 'accept' list")
    if kind == "number" and ("min" not in field or "max" not in field):
        raise ContentError(f"{where}: number field '{field['key']}' needs 'min' and 'max'")
    if kind == "choice":
        values = [option["value"] for option in field.get("options", [])]
        if field.get("answer") not in values:
            raise ContentError(f"{where}: choice field '{field['key']}' has no valid 'answer'")


def _validate_step(db: Session, where: str, cadence: str, step: dict, challenge_keys: set[str]) -> None:
    for name in ("key", "title", "type"):
        if not step.get(name):
            raise ContentError(f"{where}: missing '{name}'")
    kind, params = step["type"], step.get("params", {})
    allowed = STORY_TYPES if cadence == "story" else COUNT_TYPES
    if kind not in allowed:
        raise ContentError(f"{where}: criteria type '{kind}' is not allowed in a {cadence} mission")
    if kind in ("LESSON_COMPLETED", "STEP_COMPLETED"):
        lesson = db.scalar(select(Lesson).where(Lesson.slug == params.get("lesson")))
        if lesson is None:
            raise ContentError(f"{where}: unknown lesson '{params.get('lesson')}'")
        if kind == "STEP_COMPLETED" and not db.scalar(select(LessonStep.id).where(
                LessonStep.lesson_id == lesson.id, LessonStep.key == params.get("step"))):
            raise ContentError(f"{where}: lesson '{lesson.slug}' has no step '{params.get('step')}'")
    elif kind == "QUIZ_PASSED":
        if not db.scalar(select(Quiz.id).join(Chapter).where(Chapter.slug == params.get("chapter"))):
            raise ContentError(f"{where}: no self-check for chapter '{params.get('chapter')}'")
    elif kind == "CHALLENGE_SOLVED":
        if params.get("challenge") not in challenge_keys:
            raise ContentError(f"{where}: unknown Field Guide challenge '{params.get('challenge')}'")
    elif kind == "COMMAND_OUTPUT":
        try:
            validate_command_check(params.get("check", {}), where)
        except ValueError as error:
            raise ContentError(str(error)) from error
        if not params.get("hints"):
            raise ContentError(f"{where}: a terminal step needs hints (the last one is the full command)")
    elif kind == "FINDINGS":
        fields = params.get("fields", [])
        if not fields:
            raise ContentError(f"{where}: a findings step needs at least one field")
        for field in fields:
            _validate_field(where, field)


def sync_missions(db: Session) -> dict:
    data = read_file()
    challenge_keys = {c.key for c in load_guide().challenges}
    badge_codes = set(db.scalars(select(Badge.code)))
    existing = {m.code: m for m in db.scalars(select(Mission))}
    seen, counts = set(), {"story": 0, "daily": 0, "weekly": 0}

    for order, item in enumerate(data["missions"]):
        code = item.get("code", "")
        where = f"mission '{code}'"
        if not code or code in seen:
            raise ContentError(f"{where}: missing or repeated code")
        cadence = item.get("cadence")
        if cadence not in CADENCES:
            raise ContentError(f"{where}: cadence must be one of {CADENCES}")
        if item.get("badge") and item["badge"] not in badge_codes:
            raise ContentError(f"{where}: unknown badge '{item['badge']}'")
        if item.get("needs") not in NEEDS:
            raise ContentError(f"{where}: unknown 'needs' value '{item.get('needs')}'")
        for required in item.get("requires", []):
            if required not in seen:
                raise ContentError(f"{where}: requires '{required}', which must come earlier in the file")
        if not item.get("steps"):
            raise ContentError(f"{where}: a mission needs at least one step")
        seen.add(code)
        counts[cadence] += 1

        mission = existing.get(code) or Mission(code=code)
        mission.cadence, mission.title = cadence, item["title"]
        mission.difficulty = item.get("difficulty", "beginner")
        mission.icon = item.get("icon", "target")
        mission.order = order
        mission.summary = item.get("summary", "")
        mission.content_json = {key: item[key] for key in ("story", "debrief", "badge", "terminal", "needs")
                                if key in item}
        mission.requires_json = item.get("requires", [])
        mission.xp_reward, mission.coin_reward = item.get("xp", 0), item.get("coins", 0)
        mission.active = True
        db.add(mission)
        db.flush()

        steps = {s.key: s for s in mission.steps}
        keys = []
        for s_order, step in enumerate(item["steps"]):
            step_where = f"{where}, step '{step.get('key')}'"
            _validate_step(db, step_where, cadence, step, challenge_keys)
            if step["key"] in keys:
                raise ContentError(f"{step_where}: repeated step key")
            keys.append(step["key"])
            row = steps.get(step["key"]) or MissionStep(mission=mission, key=step["key"])
            row.order, row.title = s_order, step["title"]
            row.instruction = step.get("instruction", "")
            row.criteria_type = step["type"]
            row.criteria_params_json = step.get("params", {})
            row.target_count = max(1, int(step.get("target", 1)))
            db.add(row)
        for key, row in steps.items():
            if key not in keys:
                db.delete(row)

    for code, mission in existing.items():
        if code not in seen:
            mission.active = False  # keep players' history, stop offering it
    db.commit()
    return counts
