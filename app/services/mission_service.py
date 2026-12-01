"""
The mission engine (blueprint section 7).

Three kinds of mission, all stored the same way (missions -> mission_steps):
- story   M-001 ... M-007, started by the player, unlocked one after another, done once
- daily   3 picked each day from a pool, period_key = the player's local date ("2026-11-28")
- weekly  2 picked each week from a pool, period_key = the ISO week ("2026-W48")

How progress works
- Most steps are FACTS the rest of CyberGuard already stores: a lesson completed, a quiz score,
  a Field Guide challenge solved, commands run today. The engine re-checks them whenever
  something happens (it listens to the event bus) and when a mission page is opened.
- Two kinds of step happen inside the Mission Center itself and are RECORDED on the
  user_mission_steps row: COMMAND_OUTPUT (a command in the mission's own terminal printed the
  right thing) and FINDINGS (the player reported answers, checked here on the server).
- When every step is done the mission completes once: reward through the XP ledger
  (source_key "mission:M-002" or "mission:D-LESSON:2026-11-28"), a notification, and the
  "mission.completed" event, which the badge engine answers.

Answers and command checks never leave the server: the views below strip them.
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.gamification.badges  # noqa: F401  (registers badge rules, including mission badges)
from app.cgos.challenges import load_guide
from app.cgos.checks import matches
from app.gamification.clock import local_today, zone_for
from app.gamification.events import emit, on
from app.gamification.rewards import RewardSummary, award, notify
from app.missions.content import read_file
from app.models.academy import (
    Chapter, Lesson, LessonStep, Quiz, QuizAttempt, UserLessonProgress, UserStepProgress,
)
from app.models.cgos import OsCommandLog, OsSession
from app.models.gamification import ActivityDay, Badge, XPLedger
from app.models.missions import Mission, MissionStep, UserMission, UserMissionStep
from app.models.user import User
from app.security.rate_limit import SlidingWindowLimiter
from app.services import academy_service

findings_rate = SlidingWindowLimiter(max_events=10, window_seconds=60)
RECORDED = ("COMMAND_OUTPUT", "FINDINGS")


class MissionError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


# ----------------------------------------------------------------------------- periods

@dataclass
class Periods:
    today: date
    day_key: str
    week_key: str
    day_start: datetime   # UTC
    day_end: datetime
    week_start: datetime
    week_end: datetime
    day_resets: datetime
    week_resets: datetime


def periods_for(user: User, now: datetime | None = None) -> Periods:
    zone = zone_for(user.profile.timezone)
    today = local_today(user.profile.timezone, now)
    monday = today - timedelta(days=today.weekday())
    iso = today.isocalendar()

    def utc(day: date) -> datetime:
        return datetime.combine(day, time.min, tzinfo=zone).astimezone(timezone.utc)

    return Periods(today=today, day_key=today.isoformat(), week_key=f"{iso.year}-W{iso.week:02d}",
                   day_start=utc(today), day_end=utc(today + timedelta(days=1)),
                   week_start=utc(monday), week_end=utc(monday + timedelta(days=7)),
                   day_resets=utc(today + timedelta(days=1)), week_resets=utc(monday + timedelta(days=7)))


def _window(mission: Mission, periods: Periods) -> tuple[datetime, datetime] | None:
    if mission.cadence == "daily":
        return periods.day_start, periods.day_end
    if mission.cadence == "weekly":
        return periods.week_start, periods.week_end
    return None


def _period_key(mission: Mission, periods: Periods) -> str:
    return {"daily": periods.day_key, "weekly": periods.week_key}.get(mission.cadence, "once")


# ----------------------------------------------------------------------------- facts

def _between(column, window):
    start, end = window
    return (column >= start) & (column < end)


def _count(db: Session, user: User, step: MissionStep, window) -> int:
    """How many times the fact behind a COUNT_* step happened inside the window."""
    kind, params = step.criteria_type, step.criteria_params_json
    if kind == "COUNT_LESSONS":
        return db.scalar(select(func.count(UserLessonProgress.id)).where(
            UserLessonProgress.user_id == user.id, UserLessonProgress.status == "completed",
            _between(UserLessonProgress.completed_at, window))) or 0
    if kind in ("COUNT_STEPS", "COUNT_SANDBOX_WINS"):
        query = select(func.count(UserStepProgress.id)).join(LessonStep).where(
            UserStepProgress.user_id == user.id, _between(UserStepProgress.completed_at, window))
        if kind == "COUNT_SANDBOX_WINS":
            query = query.where(LessonStep.check_type == "sandbox_result")
        return db.scalar(query) or 0
    if kind in ("COUNT_QUIZ_PASSES", "COUNT_PERFECT_QUIZZES"):
        minimum = 100 if kind == "COUNT_PERFECT_QUIZZES" else params.get("min_score", 80)
        return db.scalar(select(func.count(QuizAttempt.id)).where(
            QuizAttempt.user_id == user.id, QuizAttempt.score >= minimum,
            _between(QuizAttempt.submitted_at, window))) or 0
    if kind == "COUNT_COMMANDS":
        return db.scalar(select(func.count(OsCommandLog.id)).join(OsSession).where(
            OsSession.user_id == user.id, OsCommandLog.exit_code == 0,
            _between(OsCommandLog.created_at, window))) or 0
    if kind == "COUNT_CHALLENGES":
        return db.scalar(select(func.count(XPLedger.id)).where(
            XPLedger.user_id == user.id, XPLedger.source_key.like("terminal:%"),
            _between(XPLedger.created_at, window))) or 0
    if kind == "COUNT_STORY_MISSIONS":
        return db.scalar(select(func.count(UserMission.id)).join(Mission).where(
            UserMission.user_id == user.id, Mission.cadence == "story", UserMission.status == "completed",
            _between(UserMission.completed_at, window))) or 0
    if kind == "COUNT_ACTIVE_DAYS":
        start, end = window
        return db.scalar(select(func.count(ActivityDay.id)).where(
            ActivityDay.user_id == user.id, ActivityDay.day >= _local(start, user), ActivityDay.day < _local(end, user))) or 0
    return 0


def _local(moment: datetime, user: User) -> date:
    return moment.astimezone(zone_for(user.profile.timezone)).date()


def _fact_done(db: Session, user: User, step: MissionStep) -> bool:
    """Story steps that are facts stored elsewhere in CyberGuard."""
    kind, params = step.criteria_type, step.criteria_params_json
    if kind == "LESSON_COMPLETED":
        return bool(db.scalar(select(UserLessonProgress.id).join(Lesson).where(
            UserLessonProgress.user_id == user.id, UserLessonProgress.status == "completed",
            Lesson.slug == params["lesson"])))
    if kind == "STEP_COMPLETED":
        return bool(db.scalar(select(UserStepProgress.id).join(LessonStep).join(Lesson).where(
            UserStepProgress.user_id == user.id, Lesson.slug == params["lesson"], LessonStep.key == params["step"])))
    if kind == "QUIZ_PASSED":
        quiz = db.scalar(select(Quiz).join(Chapter).where(Chapter.slug == params["chapter"]))
        best = academy_service.best_quiz_score(db, user, quiz) if quiz else None
        return best is not None and best >= params.get("min_score", quiz.pass_mark)
    if kind == "CHALLENGE_SOLVED":
        return bool(db.scalar(select(XPLedger.id).where(
            XPLedger.user_id == user.id, XPLedger.source_key == f"terminal:{params['challenge']}")))
    if kind == "AVATAR_CHOSEN":
        return bool(user.profile.onboarding_done)
    return False


# ----------------------------------------------------------------------------- progress

def _progress_row(db: Session, um: UserMission, step: MissionStep) -> UserMissionStep:
    row = next((r for r in um.steps if r.step_id == step.id), None)
    if row is None:
        row = UserMissionStep(user_mission_id=um.id, step_id=step.id)
        um.steps.append(row)
        db.flush()
    return row


def _evaluate(db: Session, user: User, um: UserMission, periods: Periods) -> bool:
    """Update every step's progress. True when all steps are done."""
    mission = um.mission
    window = _window(mission, periods)
    all_done = True
    for step in mission.steps:
        row = _progress_row(db, um, step)
        if row.completed_at is None and step.criteria_type not in RECORDED:
            if step.criteria_type.startswith("COUNT_"):
                row.progress_count = min(step.target_count, _count(db, user, step, window))
                done = row.progress_count >= step.target_count
            else:
                done = _fact_done(db, user, step)
                row.progress_count = 1 if done else 0
            if done:
                row.completed_at = datetime.now(timezone.utc)
        all_done = all_done and row.completed_at is not None
    return all_done


def _complete(db: Session, user: User, um: UserMission) -> RewardSummary:
    mission = um.mission
    um.status = "completed"
    um.completed_at = datetime.now(timezone.utc)
    db.flush()
    key = f"mission:{mission.code}" if mission.cadence == "story" else f"mission:{mission.code}:{um.period_key}"
    label = {"story": "Mission", "daily": "Daily mission", "weekly": "Weekly mission"}[mission.cadence]
    summary = award(db, user, key, xp=mission.xp_reward, coins=mission.coin_reward,
                    reason=f"{label} complete: {mission.title}")
    if not summary.is_empty:
        summary.missions.append({"code": mission.code, "title": mission.title, "cadence": mission.cadence,
                                 "xp": mission.xp_reward, "coins": mission.coin_reward})
    notify(db, user, "mission", f"{label} complete: {mission.title}",
           f"+{mission.xp_reward} XP, +{mission.coin_reward} coins.",
           f"/missions/{mission.code}" if mission.cadence == "story" else "/missions")
    summary.merge(emit(db, user, "mission.completed", mission=mission))
    return summary


def refresh(db: Session, user: User, now: datetime | None = None) -> RewardSummary:
    """Re-check every active mission of this player and complete the finished ones.
    Story missions first, so a story mission finished now counts for this week's weekly."""
    periods = periods_for(user, now)
    _ensure_periodic(db, user, periods)
    summary = RewardSummary()
    for cadence in ("story", "daily", "weekly"):
        query = select(UserMission).join(Mission).where(
            UserMission.user_id == user.id, UserMission.status == "active", Mission.cadence == cadence,
            Mission.active.is_(True))
        if cadence == "daily":
            query = query.where(UserMission.period_key == periods.day_key)
        elif cadence == "weekly":
            query = query.where(UserMission.period_key == periods.week_key)
        for um in db.scalars(query).all():
            if _evaluate(db, user, um, periods):
                summary.merge(_complete(db, user, um))
    return summary


# ----------------------------------------------------------------------------- daily and weekly picks

def _feasible(db: Session, user: User, mission: Mission, target: int) -> bool:
    """Do not hand out a mission the player has nothing left to do for (e.g. every lesson done)."""
    needs = mission.content_json.get("needs")
    if not needs:
        return True
    if needs == "unsolved_challenges":
        solved = db.scalar(select(func.count(XPLedger.id)).where(
            XPLedger.user_id == user.id, XPLedger.source_key.like("terminal:%"))) or 0
        return len(load_guide().challenges) - solved >= target
    if needs == "open_story_missions":
        open_count = db.scalar(select(func.count(Mission.id)).where(
            Mission.cadence == "story", Mission.active.is_(True), ~Mission.id.in_(
                select(UserMission.mission_id).where(UserMission.user_id == user.id, UserMission.status == "completed"))))
        return (open_count or 0) >= target

    done_lessons = academy_service.completed_lesson_ids(db, user)
    open_lessons = [lesson for lesson in db.scalars(select(Lesson))
                    if lesson.id not in done_lessons and (academy_service.has_full_access(user) or
                        academy_service.path_is_unlocked(db, lesson.chapter.course.path, done_lessons))]
    if needs == "incomplete_lessons":
        return len(open_lessons) >= target
    done_steps = set(db.scalars(select(UserStepProgress.step_id).where(UserStepProgress.user_id == user.id)))
    steps = [s for lesson in open_lessons for s in lesson.steps if s.id not in done_steps]
    if needs == "incomplete_sandbox_steps":
        steps = [s for s in steps if s.check_type == "sandbox_result"]
    return len(steps) >= target


def _pick(user: User, period_key: str, missions: list[Mission], count: int) -> list[Mission]:
    """A stable choice per player and period: same three all day, different for each player."""
    def score(m: Mission) -> str:
        return hashlib.sha256(f"{user.id}:{period_key}:{m.code}".encode()).hexdigest()
    return sorted(missions, key=score)[:count]


def _ensure_periodic(db: Session, user: User, periods: Periods) -> None:
    counts = _pool_sizes()
    for cadence, key in (("daily", periods.day_key), ("weekly", periods.week_key)):
        taken = db.scalar(select(func.count(UserMission.id)).join(Mission).where(
            UserMission.user_id == user.id, Mission.cadence == cadence, UserMission.period_key == key)) or 0
        if taken:
            continue
        pool = [m for m in db.scalars(select(Mission).where(Mission.cadence == cadence, Mission.active.is_(True))
                                      .order_by(Mission.order))
                if _feasible(db, user, m, max((s.target_count for s in m.steps), default=1))]
        for mission in _pick(user, key, pool, counts[cadence]):
            try:
                with db.begin_nested():
                    db.add(UserMission(user_id=user.id, mission_id=mission.id, period_key=key))
                    db.flush()
            except IntegrityError:
                pass  # another request assigned it at the same moment


_POOL_SIZES: dict | None = None


def _pool_sizes() -> dict:
    global _POOL_SIZES
    if _POOL_SIZES is None:
        data = read_file()
        _POOL_SIZES = {"daily": data.get("daily_count", 3), "weekly": data.get("weekly_count", 2)}
    return _POOL_SIZES


# ----------------------------------------------------------------------------- story missions

def _get_story(db: Session, code: str) -> Mission:
    mission = db.scalar(select(Mission).where(Mission.code == code.upper(), Mission.cadence == "story",
                                              Mission.active.is_(True)))
    if mission is None:
        raise MissionError(404, "Mission not found.")
    return mission


def _user_mission(db: Session, user: User, mission: Mission, period_key: str = "once") -> UserMission | None:
    return db.scalar(select(UserMission).where(
        UserMission.user_id == user.id, UserMission.mission_id == mission.id, UserMission.period_key == period_key))


def _completed_codes(db: Session, user: User) -> set[str]:
    return set(db.scalars(select(Mission.code).join(UserMission).where(
        UserMission.user_id == user.id, UserMission.status == "completed", Mission.cadence == "story")))


def _is_unlocked(mission: Mission, user: User, completed: set[str]) -> bool:
    return academy_service.has_full_access(user) or all(code in completed for code in mission.requires_json)


def start_mission(db: Session, user: User, code: str) -> dict:
    mission = _get_story(db, code)
    if not _is_unlocked(mission, user, _completed_codes(db, user)):
        raise MissionError(409, f"Complete {', '.join(mission.requires_json)} first.")
    if _user_mission(db, user, mission) is None:
        try:
            with db.begin_nested():
                db.add(UserMission(user_id=user.id, mission_id=mission.id, period_key="once"))
                db.flush()
        except IntegrityError:
            pass
    summary = refresh(db, user)  # steps already done earlier count straight away
    db.commit()
    return {"mission": mission_view(db, user, code), "reward": summary.to_dict()}


def _normalise(value) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().strip(".").lower()


def _number(value) -> float | None:
    match = re.search(r"-?\d+(?:\.\d+)?", str(value or "").replace(",", ""))
    return float(match.group()) if match else None


def check_field(field: dict, value) -> bool:
    kind = field["type"]
    if kind == "text":
        return _normalise(value) in {_normalise(a) for a in field["accept"]}
    if kind == "number":
        number = _number(value)
        return number is not None and field["min"] <= number <= field["max"]
    if kind == "choice":
        return value == field["answer"]
    return False


def submit_findings(db: Session, user: User, code: str, step_key: str, answers: dict) -> dict:
    mission = _get_story(db, code)
    um = _user_mission(db, user, mission)
    if um is None:
        raise MissionError(409, "Start the mission first.")
    step = next((s for s in mission.steps if s.key == step_key and s.criteria_type == "FINDINGS"), None)
    if step is None:
        raise MissionError(404, "This mission has no such report.")
    key = str(user.id)
    if findings_rate.is_blocked(key):
        raise MissionError(429, f"Too many reports in a minute. Check your evidence and try again in "
                                f"{findings_rate.retry_after(key)} s.")
    findings_rate.hit(key)

    answers = answers if isinstance(answers, dict) else {}
    results = {f["key"]: check_field(f, answers.get(f["key"])) for f in step.criteria_params_json["fields"]}
    row = _progress_row(db, um, step)
    correct = all(results.values())
    if row.completed_at is None:
        row.attempts += 1
        if correct:
            row.progress_count, row.completed_at = 1, datetime.now(timezone.utc)
    summary = refresh(db, user)
    db.commit()
    right = sum(results.values())
    return {"correct": correct, "fields": results,
            "feedback": step.criteria_params_json.get("success_text") if correct else
            f"{right} of {len(results)} answers are right. Check the evidence for the others.",
            "reward": summary.to_dict(), "mission": mission_view(db, user, code)}


def check_terminal(db: Session, user: User, code: str, result) -> dict | None:
    """After a command in a mission terminal: did it complete one of the mission's terminal steps?"""
    mission = db.scalar(select(Mission).where(Mission.code == code))
    um = _user_mission(db, user, mission) if mission else None
    if um is None:
        return None
    done = []
    for step in mission.steps:
        if step.criteria_type != "COMMAND_OUTPUT":
            continue
        row = _progress_row(db, um, step)
        if row.completed_at is None and any(matches(step.criteria_params_json["check"], p) for p in result.pipelines):
            row.progress_count, row.completed_at = 1, datetime.now(timezone.utc)
            done.append({"key": step.key, "title": step.title,
                         "success_text": step.criteria_params_json.get("success_text")})
    if not done:
        return None
    summary = refresh(db, user)
    db.commit()
    return {"steps": done, "reward": summary.to_dict(), "mission_completed": um.status == "completed"}


def terminal_settings(db: Session, user: User, code: str) -> dict:
    """What the terminal service needs to open a mission terminal (raises if not allowed)."""
    mission = _get_story(db, code)
    if _user_mission(db, user, mission) is None:
        raise MissionError(409, "Start the mission first.")
    terminal = mission.content_json.get("terminal")
    if not terminal:
        raise MissionError(400, "This mission has no terminal.")
    return {**terminal, "code": mission.code}


def terminal_hint(db: Session, user: User, code: str) -> dict:
    """For `cg mission` / `cg hint` inside a mission terminal: the first unfinished terminal step."""
    mission = db.scalar(select(Mission).where(Mission.code == code))
    um = _user_mission(db, user, mission) if mission else None
    done = {r.step_id for r in um.steps if r.completed_at} if um else set()
    for step in (mission.steps if mission else []):
        if step.criteria_type == "COMMAND_OUTPUT" and step.id not in done:
            return {"title": step.title, "instruction": step.instruction, "hints": step.criteria_params_json["hints"]}
    return {}


# ----------------------------------------------------------------------------- views (never answers)

def _link(step: MissionStep, mission: Mission) -> dict | None:
    params = step.criteria_params_json
    if step.criteria_type in ("LESSON_COMPLETED", "STEP_COMPLETED"):
        return {"href": f"/academy/lesson/{params['lesson']}", "label": "Open the lesson"}
    if step.criteria_type == "QUIZ_PASSED":
        return {"href": f"/academy/self-check/{params['chapter']}", "label": "Open the self-check"}
    if step.criteria_type in ("CHALLENGE_SOLVED", "COUNT_COMMANDS", "COUNT_CHALLENGES"):
        return {"href": "/lab/terminal", "label": "Open the CyberGuard Terminal"}
    if step.criteria_type == "AVATAR_CHOSEN":
        return {"href": "/onboarding", "label": "Open the welcome tour"}
    if step.criteria_type in ("COUNT_LESSONS", "COUNT_STEPS", "COUNT_SANDBOX_WINS"):
        return {"href": "/academy", "label": "Go to the Academy"}
    if step.criteria_type in ("COUNT_QUIZ_PASSES", "COUNT_PERFECT_QUIZZES"):
        return {"href": "/academy", "label": "Find a self-check"}
    if step.criteria_type == "COUNT_STORY_MISSIONS":
        return {"href": "/missions", "label": "Open the mission map"}
    return None


def _step_view(step: MissionStep, row: UserMissionStep | None) -> dict:
    params = step.criteria_params_json
    view = {"key": step.key, "title": step.title, "instruction": step.instruction, "type": step.criteria_type,
            "target": step.target_count, "progress": row.progress_count if row else 0,
            "done": bool(row and row.completed_at), "link": _link(step, step.mission)}
    if step.criteria_type == "COMMAND_OUTPUT":
        view["hints"] = params.get("hints", [])
        if view["done"]:
            view["success_text"] = params.get("success_text")
    if step.criteria_type == "FINDINGS":
        view["fields"] = [{k: f[k] for k in ("key", "label", "type", "placeholder", "help") if k in f}
                          | ({"options": f["options"]} if f["type"] == "choice" else {})
                          for f in params["fields"]]
        view["attempts"] = row.attempts if row else 0
        if view["done"]:
            view["success_text"] = params.get("success_text")
    return view


def _badge(db: Session, mission: Mission) -> dict | None:
    code = mission.content_json.get("badge")
    badge = db.scalar(select(Badge).where(Badge.code == code)) if code else None
    return {"code": badge.code, "name": badge.name, "icon": badge.icon, "rarity": badge.rarity} if badge else None


def _status(mission: Mission, um: UserMission | None, unlocked: bool) -> str:
    if um is not None:
        return um.status  # active or completed
    return "available" if unlocked else "locked"


def mission_view(db: Session, user: User, code: str) -> dict:
    mission = _get_story(db, code)
    um = _user_mission(db, user, mission)
    completed = _completed_codes(db, user)
    unlocked = _is_unlocked(mission, user, completed)
    rows = {r.step_id: r for r in (um.steps if um else [])}
    steps = [_step_view(step, rows.get(step.id)) for step in mission.steps]
    content = mission.content_json
    return {
        "code": mission.code, "title": mission.title, "difficulty": mission.difficulty, "icon": mission.icon,
        "summary": mission.summary, "story": content.get("story", []),
        "debrief": content.get("debrief", []) if um is not None and um.status == "completed" else [],
        "status": _status(mission, um, unlocked), "requires": mission.requires_json,
        "xp": mission.xp_reward, "coins": mission.coin_reward, "badge": _badge(db, mission),
        "terminal": {"task": content["terminal"]["task"]} if content.get("terminal") else None,
        "steps": steps, "steps_done": sum(s["done"] for s in steps),
        "started_at": um.started_at if um else None, "completed_at": um.completed_at if um else None,
        "full_access": academy_service.has_full_access(user),
    }


def _periodic_view(db: Session, user: User, cadence: str, key: str) -> list[dict]:
    rows = db.scalars(select(UserMission).join(Mission).where(
        UserMission.user_id == user.id, Mission.cadence == cadence, UserMission.period_key == key)
        .order_by(Mission.order)).all()
    items = []
    for um in rows:
        mission = um.mission
        step = mission.steps[0]
        row = next((r for r in um.steps if r.step_id == step.id), None)
        items.append({"code": mission.code, "title": mission.title, "summary": mission.summary, "icon": mission.icon,
                      "xp": mission.xp_reward, "coins": mission.coin_reward, "status": um.status,
                      "progress": min(step.target_count, row.progress_count) if row else 0,
                      "target": step.target_count, "step": step.title, "link": _link(step, mission)})
    return items


def overview(db: Session, user: User) -> dict:
    summary = refresh(db, user)
    db.commit()
    periods = periods_for(user)
    completed = _completed_codes(db, user)
    story = []
    for mission in db.scalars(select(Mission).where(Mission.cadence == "story", Mission.active.is_(True))
                              .order_by(Mission.order)):
        um = _user_mission(db, user, mission)
        done_steps = sum(1 for r in (um.steps if um else []) if r.completed_at)
        story.append({"code": mission.code, "title": mission.title, "difficulty": mission.difficulty,
                      "icon": mission.icon, "summary": mission.summary, "requires": mission.requires_json,
                      "status": _status(mission, um, _is_unlocked(mission, user, completed)),
                      "xp": mission.xp_reward, "coins": mission.coin_reward, "badge": _badge(db, mission),
                      "steps_total": len(mission.steps), "steps_done": done_steps})
    daily = _periodic_view(db, user, "daily", periods.day_key)
    weekly = _periodic_view(db, user, "weekly", periods.week_key)
    total_completed = db.scalar(select(func.count(UserMission.id)).where(
        UserMission.user_id == user.id, UserMission.status == "completed")) or 0
    return {"story": story, "daily": daily, "weekly": weekly,
            "resets": {"daily": periods.day_resets, "weekly": periods.week_resets, "week": periods.week_key},
            "stats": {"story_done": len(completed), "story_total": len(story), "completed_total": total_completed},
            "full_access": academy_service.has_full_access(user),
            "reward": summary.to_dict()}


def daily_card(db: Session, user: User) -> dict:
    """For the Command Center: today's three missions."""
    refresh(db, user)
    db.commit()
    periods = periods_for(user)
    return {"items": _periodic_view(db, user, "daily", periods.day_key), "resets": periods.day_resets}


def completed_story_count(db: Session, user: User) -> int:
    return len(_completed_codes(db, user))


# ----------------------------------------------------------------------------- event listeners

def _on_activity(db: Session, user: User, **_data) -> RewardSummary:
    return refresh(db, user)


for _event in ("lesson.completed", "step.completed", "quiz.submitted", "terminal.command",
               "terminal.challenge_solved", "onboarding.completed"):
    on(_event)(_on_activity)
