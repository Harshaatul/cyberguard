"""
Training Academy business rules.

Unlocking
- Administrators have FULL ACCESS (has_full_access): every path, lesson and step is open, steps can
  be done in any order, and the lesson page lets them skip tasks. Useful for presenting the project.
- A path is open if it has no unlock rule, or its rule is met ({"course": slug} or {"chapter": slug}).
- Inside a course, lessons open one after another: the first lesson is open, each next one
  opens when the previous one is completed.
- Inside a lesson, steps must be completed IN ORDER. The server checks this, so skipping
  ahead by calling the API directly does not work.

Verifying a step (check_type)
- none            : reading step; completes when the learner presses Next.
- replay_watched  : the replay reached its last frame (the browser reports this).
- sandbox_result  : the SERVER ran the sandbox and saw the step's secret goal in "achieved".
- sort            : the learner's card placement matches the secret answer.
- ip_block        : the learner blocked the IP the secret answer names.
- command_output  : the learner ran the right commands in the lesson's CyberGuard OS terminal
                    (checked by app/services/terminal_service.py when the command runs).

Rewards (all through gamification.rewards.award, so each is paid once)
- step:<lesson>:<key>   per verified step      (10 XP, or more for practical challenges)
- lesson:<slug>         when every step is done (50 XP, 10 coins)
- course:<slug>         when every lesson is done (200 XP, 50 coins) + the course badge
- quiz:<chapter>:pass / :perfect  for optional self-checks
"""

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.gamification.badges  # noqa: F401  (registers badge rules)
from app.academy.sandboxes import SANDBOXES
from app.gamification.events import emit
from app.gamification.rewards import RewardSummary, award
from app.models.academy import (
    Chapter, Course, LearningPath, Lesson, LessonStep, Quiz, QuizAttempt,
    UserLessonProgress, UserStepProgress,
)
from app.models.user import User
from app.security.rate_limit import SlidingWindowLimiter

sandbox_runs = SlidingWindowLimiter(max_events=30, window_seconds=10)


class AcademyError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


# ----------------------------------------------------------------------------- lookups

def has_full_access(user: User | None) -> bool:
    """Administrators can open everything without unlocking it (for demos and checking content)."""
    return bool(user and user.is_admin)


def completed_lesson_ids(db: Session, user: User) -> set[int]:
    return set(db.scalars(select(UserLessonProgress.lesson_id).where(
        UserLessonProgress.user_id == user.id, UserLessonProgress.status == "completed")))


def completed_step_ids(db: Session, user: User, lesson: Lesson) -> set[int]:
    return set(db.scalars(select(UserStepProgress.step_id).join(LessonStep).where(
        UserStepProgress.user_id == user.id, LessonStep.lesson_id == lesson.id)))


def course_lessons(course: Course) -> list[Lesson]:
    return [lesson for chapter in course.chapters for lesson in chapter.lessons]


def course_is_complete(course: Course, done: set[int]) -> bool:
    lessons = course_lessons(course)
    has_planned = any(chapter.planned_json for chapter in course.chapters)
    return bool(lessons) and not has_planned and all(l.id in done for l in lessons)


def path_is_unlocked(db: Session, path: LearningPath, done: set[int]) -> bool:
    rule = path.unlock_json or {}
    if "course" in rule:
        course = db.scalar(select(Course).where(Course.slug == rule["course"]))
        return course is not None and course_is_complete(course, done)
    if "chapter" in rule:
        chapter = db.scalar(select(Chapter).where(Chapter.slug == rule["chapter"]))
        return chapter is not None and bool(chapter.lessons) and all(l.id in done for l in chapter.lessons)
    return True


def unlock_text(db: Session, path: LearningPath) -> str | None:
    rule = path.unlock_json or {}
    if "course" in rule:
        course = db.scalar(select(Course).where(Course.slug == rule["course"]))
        return f"Complete the course \"{course.title if course else rule['course']}\" to unlock."
    if "chapter" in rule:
        chapter = db.scalar(select(Chapter).where(Chapter.slug == rule["chapter"]))
        return f"Complete the chapter \"{chapter.title if chapter else rule['chapter']}\" to unlock."
    return None


def lesson_is_unlocked(db: Session, user: User, lesson: Lesson, done: set[int] | None = None) -> bool:
    if has_full_access(user):
        return True
    done = completed_lesson_ids(db, user) if done is None else done
    course = lesson.chapter.course
    if not path_is_unlocked(db, course.path, done):
        return False
    ordered = course_lessons(course)
    index = next(i for i, l in enumerate(ordered) if l.id == lesson.id)
    return index == 0 or ordered[index - 1].id in done


def _get_lesson(db: Session, slug: str) -> Lesson:
    lesson = db.scalar(select(Lesson).where(Lesson.slug == slug))
    if lesson is None:
        raise AcademyError(404, "Lesson not found.")
    return lesson


def _get_step(db: Session, step_id: int) -> LessonStep:
    step = db.get(LessonStep, step_id)
    if step is None:
        raise AcademyError(404, "Step not found.")
    return step


def _require_unlocked(db: Session, user: User, lesson: Lesson) -> None:
    if not lesson_is_unlocked(db, user, lesson):
        raise AcademyError(403, "This lesson is locked. Complete the previous lesson first.")


# ----------------------------------------------------------------------------- views

def catalogue(db: Session, user: User) -> list[dict]:
    """Every path with its course, chapters, lessons and this user's status for each."""
    done = completed_lesson_ids(db, user)
    in_progress = set(db.scalars(select(UserLessonProgress.lesson_id).where(
        UserLessonProgress.user_id == user.id, UserLessonProgress.status == "in_progress")))
    result = []
    full = has_full_access(user)
    for path in db.scalars(select(LearningPath).order_by(LearningPath.order)):
        unlocked = full or path_is_unlocked(db, path, done)
        courses = []
        for course in path.courses:
            ordered = course_lessons(course)
            previous_done = True
            chapters = []
            for chapter in course.chapters:
                lessons = []
                for lesson in chapter.lessons:
                    if lesson.id in done:
                        status = "completed"
                    elif unlocked and (previous_done or full):
                        status = "in_progress" if lesson.id in in_progress else "available"
                    else:
                        status = "locked"
                    previous_done = lesson.id in done
                    lessons.append({
                        "slug": lesson.slug, "title": lesson.title, "summary": lesson.summary,
                        "difficulty": lesson.difficulty, "est_minutes": lesson.est_minutes,
                        "xp": lesson.xp_reward + sum(s.xp_reward for s in lesson.steps), "status": status,
                    })
                chapters.append({
                    "slug": chapter.slug, "title": chapter.title, "lessons": lessons,
                    "planned": chapter.planned_json,
                    "quiz": {"title": chapter.quiz.title, "best": best_quiz_score(db, user, chapter.quiz)}
                    if chapter.quiz else None,
                })
            total = len(ordered) + sum(len(ch.planned_json) for ch in course.chapters)
            completed = sum(1 for l in ordered if l.id in done)
            next_lesson = next((l for ch in chapters for l in ch["lessons"]
                                if l["status"] in ("available", "in_progress")), None)
            courses.append({
                "slug": course.slug, "title": course.title, "description": course.description,
                "difficulty": course.difficulty, "xp_reward": course.xp_reward,
                "badge": course.badge_code, "chapters": chapters,
                "lessons_total": total, "lessons_written": len(ordered), "lessons_completed": completed,
                "percent": round(100 * completed / total) if total else 0,
                "complete": course_is_complete(course, done), "next_lesson": next_lesson,
            })
        result.append({
            "slug": path.slug, "title": path.title, "description": path.description, "icon": path.icon,
            "number": path.order + 1, "unlocked": unlocked,
            "unlock_text": None if unlocked else unlock_text(db, path), "courses": courses,
        })
    return result


def lesson_view(db: Session, user: User, slug: str) -> dict:
    lesson = _get_lesson(db, slug)
    _require_unlocked(db, user, lesson)
    progress = _ensure_progress(db, user, lesson)
    db.commit()
    done_steps = completed_step_ids(db, user, lesson)
    course = lesson.chapter.course
    ordered = course_lessons(course)
    index = next(i for i, l in enumerate(ordered) if l.id == lesson.id)
    following = ordered[index + 1] if index + 1 < len(ordered) else None
    return {
        "slug": lesson.slug, "title": lesson.title, "summary": lesson.summary,
        "difficulty": lesson.difficulty, "est_minutes": lesson.est_minutes,
        "xp_reward": lesson.xp_reward, "objectives": lesson.content_json.get("objectives", []),
        "intro": lesson.content_json.get("intro", ""),
        "course": {"slug": course.slug, "title": course.title},
        "chapter": lesson.chapter.title,
        "status": progress.status, "current_step": progress.current_step,
        "full_access": has_full_access(user),
        "next_lesson": {"slug": following.slug, "title": following.title} if following else None,
        # The browser gets everything it needs to SHOW a step - but never check_params_json.
        "steps": [{
            "id": s.id, "key": s.key, "stage": s.stage, "title": s.title,
            "blocks": s.content_json.get("blocks", []), "panel": s.content_json.get("panel"),
            "check_type": s.check_type, "xp": s.xp_reward, "coins": s.coin_reward,
            "completed": s.id in done_steps,
        } for s in lesson.steps],
    }


def _ensure_progress(db: Session, user: User, lesson: Lesson) -> UserLessonProgress:
    progress = db.scalar(select(UserLessonProgress).where(
        UserLessonProgress.user_id == user.id, UserLessonProgress.lesson_id == lesson.id))
    if progress is None:
        progress = UserLessonProgress(user_id=user.id, lesson_id=lesson.id)
        db.add(progress)
        db.flush()
    return progress


def save_position(db: Session, user: User, slug: str, step_index: int) -> None:
    """Remember which step the learner is looking at, for 'resume where you stopped'."""
    lesson = _get_lesson(db, slug)
    _require_unlocked(db, user, lesson)
    progress = _ensure_progress(db, user, lesson)
    progress.current_step = max(0, min(step_index, len(lesson.steps) - 1))
    db.commit()


# ----------------------------------------------------------------------------- completing steps

def _complete_step(db: Session, user: User, step: LessonStep) -> dict:
    """Mark one step complete (in order), pay its reward, and roll up lesson/course completion."""
    lesson = step.lesson
    _require_unlocked(db, user, lesson)
    done_steps = completed_step_ids(db, user, lesson)
    earlier = [s for s in lesson.steps if s.order < step.order]
    if not has_full_access(user) and any(s.id not in done_steps for s in earlier):
        raise AcademyError(409, "Finish the earlier steps of this lesson first.")

    summary = RewardSummary()
    newly_completed = step.id not in done_steps
    if newly_completed:
        try:
            with db.begin_nested():
                db.add(UserStepProgress(user_id=user.id, step_id=step.id))
                db.flush()
        except IntegrityError:
            newly_completed = False
    if newly_completed and (step.xp_reward or step.coin_reward):
        summary.merge(award(db, user, f"step:{lesson.slug}:{step.key}", xp=step.xp_reward,
                            coins=step.coin_reward, reason=f"{lesson.title}: {step.title}"))
    if newly_completed:
        summary.merge(emit(db, user, "step.completed", step=step))

    progress = _ensure_progress(db, user, lesson)
    progress.current_step = min(step.order + 1, len(lesson.steps) - 1)

    lesson_completed = course_completed = False
    if progress.status != "completed" and all(
            s.id in done_steps or s.id == step.id for s in lesson.steps):
        progress.status = "completed"
        progress.completed_at = datetime.now(timezone.utc)
        lesson_completed = True
        summary.merge(award(db, user, f"lesson:{lesson.slug}", xp=lesson.xp_reward,
                            coins=lesson.coin_reward, reason=f"Lesson completed: {lesson.title}"))
        summary.merge(emit(db, user, "lesson.completed", lesson=lesson))

        course = lesson.chapter.course
        db.flush()
        if course_is_complete(course, completed_lesson_ids(db, user)):
            course_completed = True
            summary.merge(award(db, user, f"course:{course.slug}", xp=course.xp_reward,
                                coins=course.coin_reward, reason=f"Course completed: {course.title}"))
            summary.merge(emit(db, user, "course.completed", course=course))

    db.commit()
    return {"step_completed": True, "lesson_completed": lesson_completed,
            "course_completed": course_completed, "reward": summary.to_dict()}


def mark_step_done(db: Session, user: User, step_id: int) -> dict:
    """For reading steps (none) and replays (replay_watched)."""
    step = _get_step(db, step_id)
    if step.check_type not in ("none", "replay_watched"):
        raise AcademyError(400, "This step is completed by doing its task, not by pressing Next.")
    return _complete_step(db, user, step)


def run_sandbox(db: Session, user: User, step_id: int, inputs: dict) -> dict:
    step = _get_step(db, step_id)
    panel = step.content_json.get("panel") or {}
    if panel.get("type") != "sandbox":
        raise AcademyError(400, "This step has no sandbox.")
    _require_unlocked(db, user, step.lesson)
    if sandbox_runs.is_blocked(str(user.id)):
        raise AcademyError(429, "Slow down a little: too many sandbox runs in a few seconds.")
    sandbox_runs.hit(str(user.id))

    result = SANDBOXES[panel["sandbox"]](inputs if isinstance(inputs, dict) else {},
                                         panel.get("mode", "vulnerable"),
                                         panel=panel, check=step.check_params_json)
    goal = step.check_params_json.get("goal")
    response = {"result": result, "step_completed": False, "reward": None, "goal_reached": False}
    if step.check_type == "sandbox_result" and goal in result.get("achieved", []):
        response["goal_reached"] = True
        try:
            response.update(_complete_step(db, user, step))
        except AcademyError as error:
            response["note"] = error.message
    return response


def submit_step(db: Session, user: User, step_id: int, answer) -> dict:
    """Sort and IP-block exercises. The correct answer stays on the server."""
    step = _get_step(db, step_id)
    _require_unlocked(db, user, step.lesson)
    check = step.check_params_json

    if step.check_type == "sort":
        placement = answer if isinstance(answer, dict) else {}
        expected = check.get("answer", {})
        results = {item: placement.get(item) == bucket for item, bucket in expected.items()}
        correct = all(results.values())
        feedback = ("All correct." if correct else
                    f"{sum(results.values())} of {len(results)} placed correctly. Move the red ones.")
        response = {"correct": correct, "items": results, "feedback": feedback}
    elif step.check_type == "ip_block":
        ip = str(answer.get("ip", "") if isinstance(answer, dict) else answer).strip()
        correct = ip == check.get("answer")
        feedback = check.get("success_text" if correct else "failure_text",
                             "Correct: that is the attacker." if correct else
                             "That address looks like normal traffic. Look for the pattern again.")
        response = {"correct": correct, "feedback": feedback}
    else:
        raise AcademyError(400, "This step is not answered this way.")

    response.update({"step_completed": False, "reward": None})
    if correct:
        response.update(_complete_step(db, user, step))
    return response


# ----------------------------------------------------------------------------- self-checks

def best_quiz_score(db: Session, user: User, quiz: Quiz) -> int | None:
    return db.scalar(select(func.max(QuizAttempt.score)).where(
        QuizAttempt.user_id == user.id, QuizAttempt.quiz_id == quiz.id))


def _get_quiz(db: Session, chapter_slug: str) -> Quiz:
    quiz = db.scalar(select(Quiz).join(Chapter).where(Chapter.slug == chapter_slug))
    if quiz is None:
        raise AcademyError(404, "Self-check not found.")
    return quiz


def quiz_view(db: Session, user: User, chapter_slug: str) -> dict:
    quiz = _get_quiz(db, chapter_slug)
    return {
        "chapter": quiz.chapter.title, "chapter_slug": chapter_slug, "title": quiz.title,
        "pass_mark": quiz.pass_mark, "course": {"slug": quiz.chapter.course.slug,
                                                 "title": quiz.chapter.course.title},
        "best": best_quiz_score(db, user, quiz),
        "questions": [{"key": q.key, "type": q.type, "prompt": q.prompt, "options": q.options_json,
                       "difficulty": q.difficulty} for q in quiz.questions],
    }


def submit_quiz(db: Session, user: User, chapter_slug: str, answers: dict) -> dict:
    quiz = _get_quiz(db, chapter_slug)
    marked = []
    for q in quiz.questions:
        chosen = answers.get(q.key)
        correct = isinstance(chosen, int) and chosen == q.answer_index
        marked.append({"key": q.key, "chosen": chosen, "correct": correct, "answer": q.answer_index,
                       "explanation": q.explanation_correct if correct else
                       (q.explanation_incorrect or q.explanation_correct)})
    score = round(100 * sum(m["correct"] for m in marked) / max(1, len(marked)))
    passed = score >= quiz.pass_mark
    db.add(QuizAttempt(user_id=user.id, quiz_id=quiz.id, score=score, passed=passed,
                       answers_json={k: v for k, v in answers.items() if isinstance(v, int)}))
    db.flush()
    summary = RewardSummary()
    if passed:
        summary.merge(award(db, user, f"quiz:{chapter_slug}:pass", xp=30, coins=10,
                            reason=f"Self-check passed: {quiz.title}"))
    if score == 100:
        summary.merge(award(db, user, f"quiz:{chapter_slug}:perfect", xp=20,
                            reason=f"Perfect self-check: {quiz.title}"))
        db.flush()
        summary.merge(emit(db, user, "quiz.perfect", quiz=quiz))
    summary.merge(emit(db, user, "quiz.submitted", quiz=quiz, score=score))
    db.commit()
    return {"score": score, "passed": passed, "pass_mark": quiz.pass_mark,
            "results": marked, "reward": summary.to_dict()}


# ----------------------------------------------------------------------------- dashboard

def dashboard_summary(db: Session, user: User) -> dict:
    """Small summary for the Command Center: progress per path and what to do next."""
    paths = catalogue(db, user)
    continue_lesson = None
    for path in paths:
        for course in path["courses"]:
            if path["unlocked"] and course["next_lesson"] and continue_lesson is None:
                continue_lesson = {**course["next_lesson"], "course": course["title"]}
    lessons_done = len(completed_lesson_ids(db, user))
    return {
        "lessons_completed": lessons_done,
        "continue": continue_lesson,
        "paths": [{"slug": p["slug"], "title": p["title"], "icon": p["icon"], "number": p["number"],
                   "unlocked": p["unlocked"], "percent": p["courses"][0]["percent"] if p["courses"] else 0,
                   "written": p["courses"][0]["lessons_written"] if p["courses"] else 0}
                  for p in paths],
    }
