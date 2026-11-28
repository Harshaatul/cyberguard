"""
Mission Center: content, story missions (start, unlock order, terminal, findings, rewards once),
daily and weekly missions, admin access, and that answers never reach the browser.
"""

from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from app.missions.content import read_file
from app.models import User, UserBadge, XPLedger
from app.models.gamification import Badge
from app.models.missions import Mission, UserMission
from app.models.user import Role
from app.services import mission_service
from app.services.mission_service import check_field
from tests.conftest import complete_onboarding, csrf_headers, register
from tests.test_academy import finish_lesson
from tests.test_terminal import Terminal, open_terminal

STORY = {m["code"]: m for m in read_file()["missions"] if m["cadence"] == "story"}
SECRET_KEYS = {"accept", "answer", "min", "max", "check", "output_regex", "output_contains", "reads"}


def all_keys(value) -> set:
    if isinstance(value, dict):
        return set(value) | set().union(*(all_keys(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(set(), *(all_keys(v) for v in value))
    return set()


@pytest.fixture()
def player(client):
    register(client)
    complete_onboarding(client)
    return client


def answers_for(code: str, step_key: str) -> dict:
    """The right answers, taken from the content file (as a careful analyst would find them)."""
    step = next(s for s in STORY[code]["steps"] if s["key"] == step_key)
    right = {}
    for field in step["params"]["fields"]:
        right[field["key"]] = (field["accept"][0] if field["type"] == "text" else
                               str(field["min"]) if field["type"] == "number" else field["answer"])
    return right


def full_command(code: str, step_key: str) -> str:
    step = next(s for s in STORY[code]["steps"] if s["key"] == step_key)
    return step["params"]["hints"][-1].split(":  ", 1)[1]


def test_content_is_complete():
    data = read_file()
    cadences = [m["cadence"] for m in data["missions"]]
    assert cadences.count("story") == 7 and cadences.count("daily") == 6 and cadences.count("weekly") == 5
    assert list(STORY) == [f"M-00{i}" for i in range(1, 8)]
    for i, code in enumerate(STORY):
        assert STORY[code].get("requires", []) == ([] if i == 0 else [f"M-00{i}"])


def test_mission_badges_point_at_real_missions(db_session_factory):
    with db_session_factory() as db:
        for badge in db.scalars(select(Badge).where(Badge.criteria_type == "MISSION_COMPLETED")):
            assert badge.criteria_params_json["mission"] in STORY, badge.code


def test_overview_hides_answers_and_assigns_daily_and_weekly(player):
    data = player.get("/api/missions").json()
    assert [m["status"] for m in data["story"]][:2] == ["available", "locked"]
    assert len(data["daily"]) == 3 and len(data["weekly"]) == 2
    assert player.get("/api/missions").json()["daily"] == data["daily"]  # stable all day
    assert not all_keys(data) & SECRET_KEYS
    for code in STORY:
        view = player.get(f"/api/missions/{code}").json()
        assert not all_keys(view) & SECRET_KEYS, code


def test_story_missions_unlock_in_order(player):
    h = csrf_headers(player)
    assert player.post("/api/missions/M-002/start", headers=h).status_code == 409
    assert player.post("/api/missions/M-404/start", headers=h).status_code == 404
    assert player.post("/api/missions/M-001/start", headers=h).status_code == 200


def test_mission_one_from_start_to_reward(player, db_session_factory):
    h = csrf_headers(player)
    with open_terminal(player, "?mission=M-001") as socket:  # not started yet: refused
        assert socket.receive_json()["type"] == "error"

    started = player.post("/api/missions/M-001/start", headers=h).json()["mission"]
    steps = {s["key"]: s for s in started["steps"]}
    assert started["status"] == "active" and steps["avatar"]["done"] is True  # chosen during onboarding
    assert steps["basics"]["done"] is False and steps["basics"]["link"]["href"].endswith("intro-to-cybersecurity")

    finish_lesson(player, "intro-to-cybersecurity")
    view = player.get("/api/missions/M-001").json()["mission"]
    assert {s["key"]: s["done"] for s in view["steps"]}["basics"] is True

    with open_terminal(player, "?mission=M-001") as socket:
        term = Terminal(socket)
        assert "M-001" in term.ready["motd"]
        assert "case file" in term.run("cg mission")["output"]
        assert "Full command" in term.run("cg hint 3")["output"]
        assert term.run("ls ~/notes")["mission"] is None
        done = term.run(full_command("M-001", "casefile"))["mission"]
        assert done["steps"][0]["key"] == "casefile" and done["mission_completed"] is False

    wrong = player.post("/api/missions/M-001/findings/report", json={"answers": {"case": "CG-9999"}}, headers=h).json()
    assert wrong["correct"] is False and wrong["fields"]["case"] is False and "answers are right" in wrong["feedback"]
    right = player.post("/api/missions/M-001/findings/report",
                        json={"answers": answers_for("M-001", "report")}, headers=h).json()
    assert right["correct"] is True and right["mission"]["status"] == "completed"
    reward = right["reward"]
    assert any(m["code"] == "M-001" for m in reward["missions"])
    assert any(b["code"] == "first-mission" for b in reward["badges"])
    assert right["mission"]["debrief"]

    again = player.post("/api/missions/M-001/findings/report",
                        json={"answers": answers_for("M-001", "report")}, headers=h).json()
    assert again["reward"]["xp"] == 0  # paid once
    with db_session_factory() as db:
        user = db.scalar(select(User))
        assert db.scalar(select(func.count(XPLedger.id)).where(
            XPLedger.user_id == user.id, XPLedger.source_key == "mission:M-001")) == 1
        assert db.scalar(select(UserBadge).join(Badge).where(Badge.code == "first-mission")) is not None
    assert player.get("/api/missions").json()["story"][1]["status"] == "available"


def test_findings_need_the_mission_and_are_rate_limited(player):
    h = csrf_headers(player)
    assert player.post("/api/missions/M-001/findings/report", json={"answers": {}}, headers=h).status_code == 409
    player.post("/api/missions/M-001/start", headers=h)
    assert player.post("/api/missions/M-001/findings/nope", json={"answers": {}}, headers=h).status_code == 404
    codes = [player.post("/api/missions/M-001/findings/report", json={"answers": {"case": "x"}}, headers=h).status_code
             for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


def test_field_checks_are_forgiving_but_exact():
    text = {"type": "text", "accept": ["203.0.113.77"]}
    assert check_field(text, " 203.0.113.77. ") and not check_field(text, "203.0.113.7")
    number = {"type": "number", "min": 47, "max": 49}
    assert check_field(number, "48 MB") and check_field(number, "47.5")
    assert check_field(number, "about 48") and not check_field(number, "50") and not check_field(number, "")
    choice = {"type": "choice", "answer": "p1"}
    assert check_field(choice, "p1") and not check_field(choice, "P1 Critical")


def test_every_story_terminal_step_completes_in_its_own_terminal(client, db_session_factory):
    """An admin can start any mission; the last hint of every terminal step must complete it."""
    register(client, username="chief", email="chief@example.com")
    with db_session_factory() as db:
        db.scalar(select(User)).role = Role.ADMIN
        db.commit()
    complete_onboarding(client)
    h = csrf_headers(client)
    for code, mission in STORY.items():
        assert client.post(f"/api/missions/{code}/start", headers=h).status_code == 200, code
        terminal_steps = [s["key"] for s in mission["steps"] if s["type"] == "COMMAND_OUTPUT"]
        with open_terminal(client, f"?mission={code}") as socket:
            term = Terminal(socket)
            for key in terminal_steps:
                reply = term.run(full_command(code, key))
                assert reply["mission"] and key in [s["key"] for s in reply["mission"]["steps"]], (code, key)
        for step in mission["steps"]:
            if step["type"] == "FINDINGS":
                result = client.post(f"/api/missions/{code}/findings/{step['key']}",
                                     json={"answers": answers_for(code, step["key"])}, headers=h).json()
                assert result["correct"] is True, (code, result["fields"])


def test_daily_mission_counts_today_and_pays_once(player, db_session_factory):
    player.get("/api/missions")  # assigns today's missions
    with db_session_factory() as db:
        user = db.scalar(select(User))
        periods = mission_service.periods_for(user)
        lesson_daily = db.scalar(select(Mission).where(Mission.code == "D-LESSON"))
        if db.scalar(select(UserMission).where(UserMission.mission_id == lesson_daily.id)) is None:
            db.add(UserMission(user_id=user.id, mission_id=lesson_daily.id, period_key=periods.day_key))
            db.commit()
    result = finish_lesson(player, "intro-to-cybersecurity")
    assert any(m["code"] == "D-LESSON" for m in result["reward"]["missions"])
    daily = {d["code"]: d for d in player.get("/api/missions").json()["daily"]}
    assert daily["D-LESSON"]["status"] == "completed" and daily["D-LESSON"]["progress"] == 1
    with db_session_factory() as db:
        key = f"mission:D-LESSON:{periods.day_key}"
        assert db.scalar(select(func.count(XPLedger.id)).where(XPLedger.source_key == key)) == 1


def test_periods_use_the_players_local_day(db_session_factory, client):
    register(client)
    with db_session_factory() as db:
        user = db.scalar(select(User))
        user.profile.timezone = "Asia/Kolkata"
        late = datetime(2026, 11, 28, 19, 0, tzinfo=timezone.utc)  # 00:30 on 29 Nov in India
        periods = mission_service.periods_for(user, late)
        assert periods.day_key == "2026-11-29" and periods.week_key == "2026-W48"
        assert periods.day_start == datetime(2026, 11, 28, 18, 30, tzinfo=timezone.utc)


def test_pick_is_stable_and_differs_between_players():
    class P:
        def __init__(self, i):
            self.id = i
    pool = [type("M", (), {"code": f"D-{n}"})() for n in "ABCDEF"]
    first = [m.code for m in mission_service._pick(P(1), "2026-11-28", pool, 3)]
    assert first == [m.code for m in mission_service._pick(P(1), "2026-11-28", pool, 3)]
    others = {tuple(m.code for m in mission_service._pick(P(i), "2026-11-28", pool, 3)) for i in range(2, 12)}
    assert len(others) > 1


def test_dashboard_card_and_nav_are_live(player):
    card = player.get("/api/missions/daily").json()
    assert len(card["items"]) == 3
    page = player.get("/missions")
    assert page.status_code == 200 and "missions" in page.text
    assert player.get("/missions/M-001").status_code == 200
