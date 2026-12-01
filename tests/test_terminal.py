"""
CyberGuard Terminal over the WebSocket: login and origin checks, commands, saved state,
Field Guide rewards (paid once), badges, and the terminal inside the Brute Force lesson.
"""

import pytest
from sqlalchemy import func, select
from starlette.websockets import WebSocketDisconnect

from app.models.cgos import OsCommandLog
from app.models.gamification import Badge, UserBadge, XPLedger
from app.models.user import User
from tests.conftest import complete_onboarding, register

ORIGIN = {"origin": "http://testserver"}


@pytest.fixture()
def player(client):
    register(client)
    complete_onboarding(client)
    return client


class Terminal:
    def __init__(self, socket):
        self.socket = socket
        self.ready = socket.receive_json()
        self.next_id = 0

    def run(self, line: str) -> dict:
        self.next_id += 1
        self.socket.send_json({"type": "exec", "id": self.next_id, "line": line})
        reply = self.socket.receive_json()
        assert reply["id"] == self.next_id
        return reply

    def complete(self, line: str) -> dict:
        self.socket.send_json({"type": "complete", "id": 0, "line": line})
        return self.socket.receive_json()


def open_terminal(client, query: str = ""):
    return client.websocket_connect(f"/ws/terminal{query}", headers=ORIGIN)


def test_terminal_page_requires_login(client):
    response = client.get("/lab/terminal", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login"


def test_terminal_page_and_nav_are_live(player):
    page = player.get("/lab/terminal")
    assert page.status_code == 200 and 'id="terminal-app"' in page.text
    assert 'href="/lab/terminal"' in page.text
    hud = player.get("/api/hud").json()  # the top bar refreshes itself from this after rewards
    assert hud["level"] == 1 and hud["coins"] >= 0


def test_socket_rejects_anonymous_and_cross_site(client, player):
    with pytest.raises(WebSocketDisconnect) as foreign:
        with player.websocket_connect("/ws/terminal", headers={"origin": "http://evil.example"}):
            pass
    assert foreign.value.code == 1008
    with pytest.raises(WebSocketDisconnect) as missing:
        with player.websocket_connect("/ws/terminal"):
            pass
    assert missing.value.code == 1008
    player.post("/api/auth/logout", headers={"X-CSRF-Token": player.cookies.get("cg_csrf", "")})
    player.cookies.delete("cg_access")
    with pytest.raises(WebSocketDisconnect) as anonymous:
        with open_terminal(player):
            pass
    assert anonymous.value.code == 4401


def test_commands_run_and_state_is_saved(player):
    with open_terminal(player) as socket:
        term = Terminal(socket)
        assert term.ready["type"] == "ready" and "CyberGuard Terminal" in term.ready["motd"]
        assert term.ready["prompt"] == {"user": "trainee", "host": "analyst-ws", "cwd": "~"}
        reply = term.run("whoami")
        assert reply["output"] == "trainee\n" and reply["exit_code"] == 0
        term.run("mkdir cases && cd cases && echo 'suspect: 203.0.113.77' > notes.txt")
        assert term.run("pwd")["output"] == "/home/trainee/cases\n"
        assert term.run("cat nope")["exit_code"] == 1

    with open_terminal(player) as socket:  # a new connection: same folder, same files, same history
        term = Terminal(socket)
        assert term.ready["prompt"]["cwd"] == "~/cases"
        assert term.ready["history"][-1] == "cat nope"
        assert term.run("cat notes.txt")["output"] == "suspect: 203.0.113.77\n"
        assert "whoami" in term.run("history")["output"]


def test_tab_completion(player):
    with open_terminal(player) as socket:
        term = Terminal(socket)
        assert term.complete("whoa")["matches"] == ["whoami"]
        assert term.complete("cat RE")["matches"] == ["README.txt"]
        assert "/var/log/auth.log" in term.complete("cat /var/log/a")["matches"]
        assert term.complete("cd no")["matches"] == ["notes/"]


def test_field_guide_challenge_pays_once(player, db_session_factory):
    with open_terminal(player) as socket:
        term = Terminal(socket)
        first = term.run("cat README.txt")
        assert [s["key"] for s in first["solved"]] == ["read-readme"]
        assert first["reward"]["xp"] >= 40
        again = term.run("cat README.txt")
        assert again["solved"] == [] and again["reward"] is None

    guide = player.get("/api/terminal/guide").json()
    assert guide["solved"] == 1 and guide["total"] == 22
    first_challenge = guide["categories"][0]["challenges"][0]
    assert first_challenge["solved"] is True and "check" not in first_challenge  # answers stay on the server
    with db_session_factory() as db:
        assert db.scalar(select(func.count()).select_from(XPLedger).where(
            XPLedger.source_key == "terminal:read-readme")) == 1


def test_log_detective_badge_after_all_log_challenges(player, db_session_factory):
    commands = [
        'grep "Failed password" /var/log/auth.log | wc -l',
        "grep \"Failed password\" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn",
        "grep Accepted /var/log/auth.log | grep 203.0.113.77",
        "grep -i union /var/log/shop/access.log",
        "cut -d: -f2,3 /var/log/blog/access.log | uniq -c",
        'grep "UFW BLOCK" /var/log/firewall.log | grep -o "SRC=[0-9.]*" | sort | uniq -c | sort -rn',
    ]
    with open_terminal(player) as socket:
        term = Terminal(socket)
        for line in commands:
            reply = term.run(line)
            assert reply["solved"], line
            assert not reply["reward"]["badges"]
        last = term.run('grep -E "<script|onerror|onload" /var/log/blog/comments.log')
        assert [b["code"] for b in last["reward"]["badges"]] == ["log-detective"]


def test_command_line_cadet_badge_at_100_commands(player, db_session_factory):
    with db_session_factory() as db:
        badge = db.scalar(select(Badge).where(Badge.code == "command-line-cadet"))
        badge.criteria_params_json = {"count": 5}  # same rule, smaller number, faster test
        db.commit()
    with open_terminal(player) as socket:
        term = Terminal(socket)
        for _ in range(3):
            term.run("pwd")
        term.run("cat nothing-here")  # failed commands do not count
        assert not (term.run("ls")["reward"] or {}).get("badges")
        badge_reply = term.run("whoami")
        assert [b["code"] for b in badge_reply["reward"]["badges"]] == ["command-line-cadet"]
    with db_session_factory() as db:
        assert db.scalar(select(func.count()).select_from(OsCommandLog)) == 6
        assert db.scalar(select(func.count()).select_from(UserBadge).join(Badge).where(
            Badge.code == "command-line-cadet")) == 1


def test_rate_limit(player):
    with open_terminal(player) as socket:
        term = Terminal(socket)
        outputs = [term.run("pwd")["output"] for _ in range(31)]
        assert "slow down" in outputs[-1] and "slow down" not in outputs[0]


def test_bad_messages_do_not_break_the_socket(player):
    with open_terminal(player) as socket:
        term = Terminal(socket)
        socket.send_text("not json")
        assert socket.receive_json()["type"] == "error"
        socket.send_json({"type": "exec", "line": ["not", "text"]})
        assert socket.receive_json()["type"] == "error"
        assert term.run("echo still alive")["output"] == "still alive\n"


def test_disabled_account_is_disconnected(player, db_session_factory):
    with open_terminal(player) as socket:
        term = Terminal(socket)
        with db_session_factory() as db:
            user = db.scalar(select(User))
            user.token_version += 1  # what "log out everywhere" / a password change does
            db.commit()
        socket.send_json({"type": "exec", "id": 1, "line": "whoami"})
        message = socket.receive_json()
        assert message["type"] == "error" and message["fatal"]


def _brute_force_detect_step(player):
    lesson = player.get("/api/academy/lessons/brute-force")
    return lesson, next(s for s in lesson.json()["steps"] if s["key"] == "detect")


def test_lesson_terminal_is_locked_until_the_lesson_is_open(player, db_session_factory):
    from app.models.academy import LessonStep

    assert player.get("/api/academy/lessons/brute-force").status_code == 403  # a later path
    with db_session_factory() as db:
        step_id = db.scalar(select(LessonStep.id).where(LessonStep.key == "detect",
                                                        LessonStep.check_type == "command_output"))
    for query in (f"?lesson=brute-force&step={step_id}", "?lesson=brute-force&step=99999"):
        with pytest.raises(WebSocketDisconnect):
            with open_terminal(player, query) as socket:
                assert socket.receive_json()["fatal"]
                socket.receive_json()


def test_lesson_terminal_completes_the_detect_step(player, db_session_factory):
    from app.models.academy import Lesson, LessonStep, UserLessonProgress, UserStepProgress

    with db_session_factory() as db:  # open the lesson and finish the steps before "detect"
        user = db.scalar(select(User))
        for lesson in db.scalars(select(Lesson)):
            if lesson.slug != "brute-force":
                db.add(UserLessonProgress(user_id=user.id, lesson_id=lesson.id, status="completed"))
        target = db.scalar(select(Lesson).where(Lesson.slug == "brute-force"))
        for step in target.steps:
            if step.key == "detect":
                step_id = step.id
                break
            db.add(UserStepProgress(user_id=user.id, step_id=step.id))
        db.commit()

    lesson, step = _brute_force_detect_step(player)
    assert lesson.status_code == 200
    assert step["panel"]["type"] == "terminal" and "output_regex" not in str(step)
    with open_terminal(player, f"?lesson=brute-force&step={step_id}") as socket:
        term = Terminal(socket)
        assert term.ready["prompt"]["cwd"] == "/var/log"
        assert "Rank the IP" in term.run("cg lesson")["output"]
        partial = term.run('grep "Failed password" auth.log | wc -l')
        assert partial["step"] is None and partial["solved"] == []  # lesson terminals have no Field Guide
        done = term.run("grep \"Failed password\" auth.log | awk '{print $11}' | sort | uniq -c | sort -rn")
        assert done["step"]["step_completed"] is True
        assert "203.0.113.77" in done["step"]["success_text"]
        reward = done["step"]["reward"]
        assert reward["xp"] - sum(m["xp"] for m in reward.get("missions", [])) == 40  # without daily missions
    with db_session_factory() as db:
        assert db.scalar(select(UserStepProgress).where(UserStepProgress.step_id == step_id)) is not None
        assert db.get(LessonStep, step_id).check_type == "command_output"
