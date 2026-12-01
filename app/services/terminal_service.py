"""
CyberGuard Terminal service: connects the simulated shell to the database, rewards and lessons.

One terminal = one row in os_sessions, identified by (user, machine, scope):
- scope "lab"            the free CyberGuard Terminal page with the Field Guide challenges
- scope "lesson:<slug>"  the terminal inside a lesson step (its own files and folder)
- scope "mission:<code>" the terminal of a Mission Center story mission

For every command line:
1. rate limit (30 commands per 10 seconds per user), length limit (512 characters)
2. run it in the Shell against the machine image + this session's overlay
3. save the overlay and current folder; log the line in os_command_log
4. lab: check every unsolved Field Guide challenge; lesson: check the step's command_output check;
   mission: check the mission's unfinished terminal steps (mission_service.check_terminal)
5. pay rewards through the reward engine (once each, as always) and update badges
"""

from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

import app.gamification.badges  # noqa: F401  (registers badge rules)
from app.cgos.challenges import load_guide
from app.cgos.checks import matches
from app.cgos.commands import CATEGORIES
from app.cgos.commands.learning import primary_commands
from app.cgos.machines import DEFAULT_MACHINE, Machine, MachineError, compile_machine, get_machine
from app.cgos.shell import MAX_LINE, Shell
from app.cgos.vfs import VirtualFS
from app.gamification.events import emit
from app.gamification.levels import progress_for_xp
from app.gamification.rewards import RewardSummary, award
from app.models.academy import LessonStep, UserStepProgress
from app.models.cgos import OsCommandLog, OsSession
from app.models.gamification import Badge, UserBadge, XPLedger
from app.models.user import User
from app.security.rate_limit import SlidingWindowLimiter
from app.services import academy_service
from app.services.academy_service import AcademyError

command_rate = SlidingWindowLimiter(max_events=30, window_seconds=10)
MACHINE_ZONE = ZoneInfo("Asia/Kolkata")
HISTORY_SIZE = 500
LAB_SCOPE = "lab"


class TerminalError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@dataclass
class TerminalContext:
    session_id: int
    scope: str
    lesson_step_id: int | None = None
    mission_code: str | None = None


def machine_now() -> datetime:
    """The machine's clock: India time, without a time zone attached (like a real server clock)."""
    return datetime.now(MACHINE_ZONE).replace(tzinfo=None)


def _prompt(machine: Machine, cwd: str) -> dict:
    home = machine.user["home"]
    shown = "~" if cwd == home else ("~" + cwd[len(home):] if cwd.startswith(home + "/") else cwd)
    return {"user": machine.user["name"], "host": machine.hostname, "cwd": shown}


def _history(db: Session, session_id: int, limit: int = HISTORY_SIZE) -> list[str]:
    rows = db.scalars(select(OsCommandLog.command).where(OsCommandLog.session_id == session_id)
                      .order_by(OsCommandLog.id.desc()).limit(limit))
    return list(reversed(list(rows)))


def _get_or_create_session(db: Session, user: User, machine: Machine, scope: str, cwd: str) -> OsSession:
    session = db.scalar(select(OsSession).where(
        OsSession.user_id == user.id, OsSession.machine_id == machine.id, OsSession.scope == scope))
    if session is None:
        session = OsSession(user_id=user.id, machine_id=machine.id, scope=scope, cwd=cwd, prev_cwd=cwd,
                            overlay_json={})
        db.add(session)
        db.flush()
    return session


# ----------------------------------------------------------------------------- opening a terminal

def open_terminal(db: Session, user: User, *, lesson_slug: str | None = None,
                  step_id: int | None = None, mission_code: str | None = None) -> tuple[TerminalContext, dict]:
    step = None
    panel: dict = {}
    if mission_code is not None:
        from app.services import mission_service
        try:
            panel = mission_service.terminal_settings(db, user, mission_code)
        except mission_service.MissionError as error:
            raise TerminalError(error.status_code, error.message) from error
        mission_code = panel["code"]
    elif lesson_slug is not None or step_id is not None:
        step = db.get(LessonStep, step_id) if step_id is not None else None
        if step is None or step.lesson.slug != lesson_slug:
            raise TerminalError(404, "This lesson step does not exist.")
        panel = step.content_json.get("panel") or {}
        if panel.get("type") != "terminal":
            raise TerminalError(400, "This lesson step has no terminal.")
        try:
            academy_service._require_unlocked(db, user, step.lesson)
        except AcademyError as error:
            raise TerminalError(error.status_code, error.message) from error

    try:
        machine = get_machine(db, panel.get("machine", DEFAULT_MACHINE))
    except MachineError as error:
        raise TerminalError(503, str(error)) from error

    scope = f"lesson:{lesson_slug}" if step else (f"mission:{mission_code}" if mission_code else LAB_SCOPE)
    start_cwd = panel.get("cwd", machine.user["home"])
    session = _get_or_create_session(db, user, machine, scope, start_cwd)
    if step or mission_code:
        session.cwd = start_cwd  # every visit to the lesson starts in the folder the lesson needs
    db.commit()

    context = TerminalContext(session_id=session.id, scope=scope, lesson_step_id=step.id if step else None,
                              mission_code=mission_code)
    if step:
        motd = (f"CyberGuard Terminal on {machine.hostname}. Type the commands from the lesson; "
                "'cg lesson' repeats the task, 'cg hint' gives a nudge.\n")
    elif mission_code:
        motd = (f"CyberGuard Terminal on {machine.hostname}, mission {mission_code}. "
                "'cg mission' shows the current task, 'cg hint' gives a nudge.\n")
    else:
        motd = machine.motd
    ready = {
        "type": "ready",
        "machine": {"slug": machine.slug, "hostname": machine.hostname, "title": machine.title},
        "prompt": _prompt(machine, session.cwd),
        "motd": motd,
        "history": _history(db, session.id, 200),
    }
    return context, ready


# ----------------------------------------------------------------------------- running a command

def execute(db: Session, user: User, context: TerminalContext, line: str) -> dict:
    session = db.get(OsSession, context.session_id)
    if session is None or session.user_id != user.id:
        raise TerminalError(404, "Terminal session not found. Reload the page.")
    machine = compile_machine(session.machine)
    line = line.replace("\r", "").replace("\n", " ")

    def reply(output: str, exit_code: int, **extra) -> dict:
        return {"type": "result", "output": output, "exit_code": exit_code, "clear": False,
                "prompt": _prompt(machine, session.cwd), "solved": [], "reward": None, "step": None, **extra}

    if not line.strip():
        return reply("", 0)
    if len(line) > MAX_LINE:
        return reply(f"cgos: line too long ({len(line)} characters; the limit is {MAX_LINE})\n", 2)
    key = str(user.id)
    if command_rate.is_blocked(key):
        return reply(f"cgos: slow down: at most 30 commands every 10 seconds "
                     f"(try again in {command_rate.retry_after(key)} s).\n", 1)
    command_rate.hit(key)

    history = _history(db, session.id) + [line]
    fs = VirtualFS(machine.image, dict(session.overlay_json or {}), user=machine.user["name"],
                   groups=[name for name, _gid in machine.user["groups"]], clock=machine_now)
    hooks = Hooks(db, user, context, machine)
    shell = Shell(fs=fs, machine=machine, cwd=session.cwd, history=history, hooks=hooks,
                  clock=machine_now, oldpwd=session.prev_cwd)
    result = shell.run_line(line)

    if result.reset_requested:
        session.overlay_json = {}
        session.cwd = session.prev_cwd = machine.user["home"]
    else:
        if fs.changed:
            session.overlay_json = dict(fs.overlay)  # a new dict, so SQLAlchemy notices the change
        session.cwd, session.prev_cwd = shell.cwd, shell.env.get("OLDPWD", shell.cwd)
    db.add(OsCommandLog(session_id=session.id, command=line[:MAX_LINE], exit_code=result.exit_code))
    db.flush()

    summary = RewardSummary()
    solved = _check_challenges(db, user, result, summary) if context.scope == LAB_SCOPE else []
    summary.merge(emit(db, user, "terminal.command"))
    db.commit()

    step = _check_lesson_step(db, user, context, result) if context.lesson_step_id else None
    mission = None
    if context.mission_code:
        from app.services import mission_service
        mission = mission_service.check_terminal(db, user, context.mission_code, result)
    return reply(result.output, result.exit_code, clear=result.clear, reset=result.reset_requested,
                 solved=solved, reward=None if summary.is_empty else summary.to_dict(), step=step,
                 mission=mission, commands_run=commands_run(db, user))


def solved_keys(db: Session, user: User) -> set[str]:
    rows = db.scalars(select(XPLedger.source_key).where(
        XPLedger.user_id == user.id, XPLedger.source_key.like("terminal:%")))
    return {key.split(":", 1)[1] for key in rows}


def _check_challenges(db: Session, user: User, result, summary: RewardSummary) -> list[dict]:
    guide = load_guide()
    done = solved_keys(db, user)
    solved = []
    for challenge in guide.challenges:
        if challenge.key in done:
            continue
        if not any(matches(challenge.check, pipeline) for pipeline in result.pipelines):
            continue
        reward = award(db, user, challenge.source_key, xp=challenge.xp, coins=challenge.coins,
                       reason=f"Field Guide: {challenge.title}")
        if reward.is_empty:
            continue  # solved at the same moment in another tab
        done.add(challenge.key)
        summary.merge(reward)
        solved.append({"key": challenge.key, "title": challenge.title, "xp": challenge.xp,
                       "coins": challenge.coins})
        summary.merge(emit(db, user, "terminal.challenge_solved", challenge=challenge, solved=done))
    return solved


def _check_lesson_step(db: Session, user: User, context: TerminalContext, result) -> dict | None:
    step = db.get(LessonStep, context.lesson_step_id)
    if step is None or step.check_type != "command_output":
        return None
    already = db.scalar(select(UserStepProgress.id).where(
        UserStepProgress.user_id == user.id, UserStepProgress.step_id == step.id))
    if already or not any(matches(step.check_params_json, p) for p in result.pipelines):
        return None
    try:
        outcome = academy_service._complete_step(db, user, step)
    except AcademyError as error:
        return {"step_completed": False, "note": error.message}
    outcome["success_text"] = step.check_params_json.get("success_text")
    return outcome


def commands_run(db: Session, user: User) -> int:
    """Valid commands: lines that finished with exit code 0, in every terminal of this user."""
    return db.scalar(select(func.count(OsCommandLog.id)).join(OsSession).where(
        OsSession.user_id == user.id, OsCommandLog.exit_code == 0)) or 0


# ----------------------------------------------------------------------------- Tab completion

def complete(db: Session, user: User, context: TerminalContext, line: str) -> dict:
    session = db.get(OsSession, context.session_id)
    if session is None or session.user_id != user.id:
        raise TerminalError(404, "Terminal session not found. Reload the page.")
    machine = compile_machine(session.machine)
    fs = VirtualFS(machine.image, dict(session.overlay_json or {}), user=machine.user["name"],
                   groups=[name for name, _gid in machine.user["groups"]])
    shell = Shell(fs=fs, machine=machine, cwd=session.cwd, history=[])
    return {"type": "completion", **shell.complete(line[:MAX_LINE])}


# ----------------------------------------------------------------------------- the `cg` helper

def _owned_badges(db: Session, user: User, codes: tuple[str, ...]) -> set[str]:
    return set(db.scalars(select(Badge.code).join(UserBadge).where(
        UserBadge.user_id == user.id, Badge.code.in_(codes))))


class Hooks:
    """What `cg status`, `cg hint` ... need from the rest of CyberGuard."""

    def __init__(self, db: Session, user: User, context: TerminalContext, machine: Machine):
        self.db, self.user, self.context, self.machine = db, user, context, machine

    def _panel(self) -> dict:
        step = self.db.get(LessonStep, self.context.lesson_step_id) if self.context.lesson_step_id else None
        return (step.content_json.get("panel") or {}) if step else {}

    def status_text(self, io) -> str:
        profile = self.user.profile
        level = progress_for_xp(profile.total_xp)
        guide = load_guide()
        solved = solved_keys(self.db, self.user)
        count = commands_run(self.db, self.user)
        lines = [io.color(f"{self.user.username}", "1") + f"  Level {level.level} {level.rank_title}",
                 f"  XP           {profile.total_xp}   (next level in "
                 f"{level.xp_for_next - level.xp_into_level} XP)" if level.xp_for_next
                 else f"  XP           {profile.total_xp}",
                 f"  Coins        {profile.coins}",
                 f"  Field Guide  {len(solved & {c.key for c in guide.challenges})} of {len(guide.challenges)} solved",
                 f"  Commands     {count} run successfully"
                 + ("" if count >= 100 else f"  ({100 - count} more for the Command Line Cadet badge)")]
        return "\n".join(lines) + "\n"

    def challenges_text(self, io) -> str:
        guide = load_guide()
        solved = solved_keys(self.db, self.user)
        lines = []
        for key, title, _description in guide.categories:
            lines.append(io.color(title, "01;33"))
            for c in (c for c in guide.challenges if c.category == key):
                mark = io.color("[x]", "32") if c.key in solved else "[ ]"
                lines.append(f"  {mark} {c.number:>2}. {c.title}")
        lines.append("Details and hints are in the Field Guide next to the terminal, or: cg hint")
        return "\n".join(lines) + "\n"

    def _mission_task(self) -> dict:
        from app.services import mission_service
        return mission_service.terminal_hint(self.db, self.user, self.context.mission_code)

    def hint_text(self, io, number: int | None) -> str:
        if self.context.lesson_step_id:
            hints = self._panel().get("hints", [])
            title = "this lesson task"
        elif self.context.mission_code:
            task = self._mission_task()
            if not task:
                return io.color("Every terminal task of this mission is done. Check the mission page.", "32") + "\n"
            hints, title = list(task["hints"]), f"'{task['title']}'"
        else:
            solved = solved_keys(self.db, self.user)
            nxt = next((c for c in load_guide().challenges if c.key not in solved), None)
            if nxt is None:
                return io.color("Every Field Guide challenge is solved. Well done, analyst!", "32") + "\n"
            hints, title = list(nxt.hints), f"challenge {nxt.number}: {nxt.title}"
            title += f"\n  {nxt.brief}"
        if not hints:
            return "No hints for this task.\n"
        index = min(max((number or 1), 1), len(hints))
        text = f"Hint {index} of {len(hints)} for {title}\n  " + io.color(hints[index - 1], "36") + "\n"
        if index < len(hints):
            text += io.color(f"Still stuck? Type: cg hint {index + 1}", "2") + "\n"
        return text

    def lesson_text(self, io) -> str:
        if self.context.mission_code:
            task = self._mission_task()
            if not task:
                return io.color("Every terminal task of this mission is done. Check the mission page.", "32") + "\n"
            return (io.color(f"Mission {self.context.mission_code}: {task['title']}", "1") + "\n  "
                    + task["instruction"] + "\n")
        panel = self._panel()
        if not panel:
            return ("This is the free lab: no lesson is attached. The Field Guide next to the terminal lists "
                    "challenges; type 'cg challenges' to see them here.\n")
        return io.color("Your task", "1") + "\n  " + panel.get("task", "Follow the steps in the lesson.") + "\n"


# ----------------------------------------------------------------------------- pages and API

def field_guide(db: Session, user: User) -> dict:
    guide = load_guide()
    solved = solved_keys(db, user)
    owned = _owned_badges(db, user, ("command-line-cadet", "log-detective"))
    categories = []
    for key, title, description in guide.categories:
        items = [{**c.public(), "solved": c.key in solved} for c in guide.challenges if c.category == key]
        categories.append({"key": key, "title": title, "description": description, "challenges": items,
                           "solved": sum(i["solved"] for i in items), "total": len(items)})
    count = commands_run(db, user)
    return {
        "categories": categories,
        "solved": sum(c["solved"] for c in categories), "total": len(guide.challenges),
        "commands_run": count, "cadet_target": 100,
        "badges": {"command-line-cadet": "command-line-cadet" in owned, "log-detective": "log-detective" in owned},
        "log_category": guide.log_category,
    }


def command_reference() -> list[dict]:
    specs = primary_commands()
    return [{"key": key, "title": title,
             "commands": [{"name": s.name, "summary": s.summary, "usage": s.usage}
                          for s in sorted(specs, key=lambda s: s.name) if s.category == key]}
            for key, title in CATEGORIES.items()]
