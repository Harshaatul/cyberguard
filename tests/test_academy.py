"""
Phase 3 tests: Training Academy unlocking, step verification, rewards, sandboxes and secrets.
"""

import json

from sqlalchemy import select

from app.academy.content import ACADEMY_DIR
from app.models import User, UserBadge, XPLedger
from app.services import academy_service
from tests.conftest import complete_onboarding, csrf_headers, register

# Inputs that reach each sandbox goal, used to walk through lessons in tests.
GOAL_INPUTS = {
    "bypass_admin": {"username": "admin' --", "password": "x"},
    "blocked_injection": {"username": "admin' --", "password": "x"},
    "script_executed": {"comment": "<script>alert(1)</script>"},
    "payload_neutralised": {"comment": "<script>alert(1)</script>"},
    "cracked_weak": {"target": "neha"},
    "attack_stopped": {"target": "neha"},
    "strong_password": {"password": "river-candle-orbit-mango-42"},
    "decrypted": {"operation": "caesar", "shift": 3},
    "avalanche_seen": {"operation": "sha256", "text": "cyberguarD", "previous_text": "cyberguard"},
}


def lesson_file(slug):
    return json.loads((ACADEMY_DIR / "lessons" / f"{slug}.json").read_text(encoding="utf-8"))


def finish_lesson(client, slug):
    """Complete every step of a lesson through the public API, the way a learner would."""
    lesson = client.get(f"/api/academy/lessons/{slug}").json()
    source = {s["key"]: s for s in lesson_file(slug)["steps"]}
    h = csrf_headers(client)
    last = None
    for step in lesson["steps"]:
        check = source[step["key"]].get("check", {"type": "none"})
        if check["type"] in ("none", "replay_watched"):
            last = client.post(f"/api/academy/steps/{step['id']}/done", headers=h)
        elif check["type"] == "sort":
            last = client.post(f"/api/academy/steps/{step['id']}/submit", json={"answer": check["answer"]}, headers=h)
        elif check["type"] == "ip_block":
            last = client.post(f"/api/academy/steps/{step['id']}/submit", json={"answer": {"ip": check["answer"]}}, headers=h)
        elif check["type"] == "sandbox_result":
            last = client.post(f"/api/academy/steps/{step['id']}/run",
                               json={"inputs": GOAL_INPUTS[check["goal"]]}, headers=h)
        assert last.status_code == 200, (slug, step["key"], last.text)
    return last.json()


def onboarded(client):
    register(client)
    complete_onboarding(client)


def test_only_first_path_and_lesson_start_open(client):
    onboarded(client)
    paths = {p["slug"]: p for p in client.get("/api/academy/paths").json()}
    assert paths["fundamentals"]["unlocked"] is True
    assert paths["common-attacks"]["unlocked"] is False
    lessons = paths["fundamentals"]["courses"][0]["chapters"][0]["lessons"]
    assert lessons[0]["status"] == "available"
    assert lessons[1]["status"] == "locked"


def test_locked_lesson_cannot_be_opened_by_url(client):
    onboarded(client)
    assert client.get("/api/academy/lessons/cia-triad").status_code == 403
    assert client.get("/api/academy/lessons/sql-injection").status_code == 403


def test_lesson_json_never_contains_answers(client):
    onboarded(client)
    text = client.get("/api/academy/lessons/intro-to-cybersecurity").text
    assert '"answer"' not in text and "check_params" not in text
    # After unlocking, the SQLi detect step's attacker IP must still not be revealed as an answer.
    data = client.get("/api/academy/lessons/intro-to-cybersecurity").json()
    assert all("answer" not in json.dumps(s.get("panel") or {}) for s in data["steps"])


def test_steps_must_be_done_in_order(client):
    onboarded(client)
    lesson = client.get("/api/academy/lessons/intro-to-cybersecurity").json()
    defend = lesson["steps"][-1]
    response = client.post(f"/api/academy/steps/{defend['id']}/done", headers=csrf_headers(client))
    assert response.status_code == 409


def test_wrong_sort_does_not_complete_step(client):
    onboarded(client)
    lesson = client.get("/api/academy/lessons/intro-to-cybersecurity").json()
    h = csrf_headers(client)
    for step in lesson["steps"][:3]:
        client.post(f"/api/academy/steps/{step['id']}/done", headers=h)
    sort_step = lesson["steps"][3]
    wrong = {k: "normal" for k in "abcdef"}
    result = client.post(f"/api/academy/steps/{sort_step['id']}/submit", json={"answer": wrong}, headers=h).json()
    assert result["correct"] is False and result["step_completed"] is False
    assert result["items"]["b"] is True and result["items"]["a"] is False  # per-card feedback, no answer key


def test_finishing_a_lesson_pays_once_and_unlocks_the_next(client, db_session_factory):
    onboarded(client)
    result = finish_lesson(client, "intro-to-cybersecurity")
    assert result["lesson_completed"] is True
    with db_session_factory() as db:
        keys = set(db.scalars(select(XPLedger.source_key)))
    assert {"lesson:intro-to-cybersecurity", "step:intro-to-cybersecurity:try",
            "step:intro-to-cybersecurity:watch"} <= keys
    # Replaying the last step pays nothing more.
    lesson = client.get("/api/academy/lessons/intro-to-cybersecurity").json()
    again = client.post(f"/api/academy/steps/{lesson['steps'][-1]['id']}/done", headers=csrf_headers(client)).json()
    assert again["reward"]["xp"] == 0
    assert client.get("/api/academy/lessons/cia-triad").status_code == 200


def own_xp(reward: dict) -> int:
    """XP for the action itself, without any daily or weekly mission it happened to complete."""
    return reward["xp"] - sum(m["xp"] for m in reward.get("missions", []))


def test_sandbox_goal_is_checked_by_the_server(client):
    onboarded(client)
    finish_lesson(client, "intro-to-cybersecurity")
    finish_lesson(client, "cia-triad")
    finish_lesson(client, "threats-and-vulnerabilities")
    finish_lesson(client, "authentication-vs-authorization")
    lesson = client.get("/api/academy/lessons/password-security").json()
    h = csrf_headers(client)
    for step in lesson["steps"][:3]:
        client.post(f"/api/academy/steps/{step['id']}/done", headers=h)
    try_step = lesson["steps"][3]
    weak = client.post(f"/api/academy/steps/{try_step['id']}/run", json={"inputs": {"password": "sunshine"}}, headers=h).json()
    assert weak["goal_reached"] is False and weak["step_completed"] is False
    strong = client.post(f"/api/academy/steps/{try_step['id']}/run",
                         json={"inputs": {"password": "river-candle-orbit-mango-42"}}, headers=h).json()
    assert strong["step_completed"] is True and own_xp(strong["reward"]) == 75


def test_completing_course_grants_badge_and_unlocks_attack_path(client, db_session_factory):
    onboarded(client)
    for slug in ["intro-to-cybersecurity", "cia-triad", "threats-and-vulnerabilities",
                 "authentication-vs-authorization", "password-security"]:
        finish_lesson(client, slug)
    last = finish_lesson(client, "encryption-fundamentals")
    assert last["course_completed"] is True
    assert any(b["code"] == "foundations-graduate" for b in last["reward"]["badges"])
    paths = {p["slug"]: p for p in client.get("/api/academy/paths").json()}
    assert paths["common-attacks"]["unlocked"] is True
    assert client.get("/api/academy/lessons/sql-injection").status_code == 200
    with db_session_factory() as db:
        user = db.scalar(select(User))
        assert db.scalar(select(UserBadge).where(UserBadge.user_id == user.id)) is not None


def test_full_sql_injection_lesson(client):
    onboarded(client)
    for slug in ["intro-to-cybersecurity", "cia-triad", "threats-and-vulnerabilities",
                 "authentication-vs-authorization", "password-security", "encryption-fundamentals"]:
        finish_lesson(client, slug)
    result = finish_lesson(client, "sql-injection")
    assert result["lesson_completed"] is True
    paths = {p["slug"]: p for p in client.get("/api/academy/paths").json()}
    course = paths["common-attacks"]["courses"][0]
    assert course["lessons_completed"] == 1
    assert course["complete"] is False  # planned lessons still to come


def test_wrong_ip_does_not_complete_detect_step(client, db_session_factory):
    onboarded(client)
    for slug in ["intro-to-cybersecurity", "cia-triad", "threats-and-vulnerabilities",
                 "authentication-vs-authorization", "password-security", "encryption-fundamentals"]:
        finish_lesson(client, slug)
    lesson = client.get("/api/academy/lessons/sql-injection").json()
    detect = next(s for s in lesson["steps"] if s["key"] == "detect")
    result = client.post(f"/api/academy/steps/{detect['id']}/submit", json={"answer": {"ip": "198.51.100.23"}},
                         headers=csrf_headers(client)).json()
    assert result["correct"] is False


def test_self_check_hides_answers_and_pays_once(client):
    onboarded(client)
    view = client.get("/api/academy/quizzes/core-ideas").json()
    assert "answer" not in json.dumps(view["questions"])
    answers = json.loads((ACADEMY_DIR / "quizzes" / "core-ideas.json").read_text())["questions"]
    perfect = {q["key"]: q["answer"] for q in answers}
    h = csrf_headers(client)
    first = client.post("/api/academy/quizzes/core-ideas", json={"answers": perfect}, headers=h).json()
    assert first["score"] == 100 and own_xp(first["reward"]) == 50
    second = client.post("/api/academy/quizzes/core-ideas", json={"answers": perfect}, headers=h).json()
    assert own_xp(second["reward"]) == 0


def test_xss_preview_is_isolated(client):
    onboarded(client)
    for slug in ["intro-to-cybersecurity", "cia-triad", "threats-and-vulnerabilities",
                 "authentication-vs-authorization", "password-security", "encryption-fundamentals",
                 "sql-injection"]:
        finish_lesson(client, slug)
    lesson = client.get("/api/academy/lessons/cross-site-scripting").json()
    h = csrf_headers(client)
    for step in lesson["steps"][:3]:
        client.post(f"/api/academy/steps/{step['id']}/done", headers=h)
    run = client.post(f"/api/academy/steps/{lesson['steps'][3]['id']}/run",
                      json={"inputs": {"comment": "<img src=x onerror=alert(1)>"}}, headers=h).json()
    assert run["step_completed"] is True
    preview = client.get(run["result"]["preview_url"])
    assert preview.status_code == 200
    assert "default-src 'none'" in preview.headers["content-security-policy"]
    assert client.get("/sandbox/xss/not-a-real-token").status_code == 404


def test_academy_pages_render(client):
    onboarded(client)
    assert client.get("/academy").status_code == 200
    assert client.get("/academy/course/security-foundations").status_code == 200
    assert client.get("/academy/lesson/intro-to-cybersecurity").status_code == 200
    assert client.get("/academy/self-check/core-ideas").status_code == 200


def test_content_files_are_valid():
    """Every lesson's JSON passes the loader's validation rules."""
    from app.academy.content import _validate_step
    for path in (ACADEMY_DIR / "lessons").glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        for step in data["steps"]:
            _validate_step(data["slug"], step)
    assert academy_service  # module imports cleanly
