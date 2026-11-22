"""
Administrator accounts: created only from the command line, and able to open everything.
"""

import pytest
from sqlalchemy import select

from app import cli
from app.models.academy import LessonStep
from app.models.user import Role, User
from tests.conftest import complete_onboarding, csrf_headers, register


@pytest.fixture()
def cli_db(monkeypatch, db_session_factory):
    monkeypatch.setattr(cli, "SessionLocal", db_session_factory)
    return db_session_factory


def login(client, username="defender_07", password="Str0ng-pass-phrase"):
    return client.post("/api/auth/login", json={"login": username, "password": password},
                       headers=csrf_headers(client))


def test_create_admin_from_the_command_line(cli_db, monkeypatch, client):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "Admin-pass-phrase-26")
    assert cli.main(["create-admin", "--username", "chief", "--email", "chief@example.com"]) == 0
    with cli_db() as db:
        assert db.scalar(select(User).where(User.username == "chief")).role == Role.ADMIN
    assert login(client, "chief", "Admin-pass-phrase-26").status_code == 200


def test_create_admin_refuses_weak_or_mismatched_passwords(cli_db, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "short")
    assert cli.main(["create-admin", "--username", "chief", "--email", "chief@example.com"]) == 1
    answers = iter(["Admin-pass-phrase-26", "Different-pass-26"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["create-admin", "--username", "chief", "--email", "chief@example.com"]) == 1
    with cli_db() as db:
        assert db.scalar(select(User).where(User.username == "chief")) is None


def test_registering_on_the_website_never_makes_an_admin(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        assert db.scalar(select(User)).role == Role.TRAINEE


def test_admin_opens_locked_lessons_and_skips_steps(cli_db, client):
    register(client)
    complete_onboarding(client)
    assert client.get("/api/academy/lessons/brute-force").status_code == 403  # trainee: locked

    assert cli.main(["promote", "defender_07"]) == 0
    assert client.get("/api/academy/lessons/brute-force").status_code == 401  # promotion logs you out
    assert login(client).status_code == 200

    lesson = client.get("/api/academy/lessons/brute-force")
    assert lesson.status_code == 200 and lesson.json()["full_access"] is True
    paths = client.get("/api/academy/paths").json()
    assert all(p["unlocked"] for p in paths)
    assert all(l["status"] != "locked" for p in paths for c in p["courses"]
               for ch in c["chapters"] for l in ch["lessons"])

    # A later step can be completed before the earlier ones (trainees get 409 here).
    with cli_db() as db:
        defend = db.scalar(select(LessonStep).where(LessonStep.key == "defend",
                                                    LessonStep.check_type == "sandbox_result",
                                                    LessonStep.title == "Switch on lockout"))
    reply = client.post(f"/api/academy/steps/{defend.id}/run", json={"inputs": {"target": "neha"}},
                        headers=csrf_headers(client))
    assert reply.json()["step_completed"] is True
    assert reply.json()["lesson_completed"] is False  # skipped steps are not counted as done


def test_demote_takes_access_away(cli_db, client):
    register(client)
    assert cli.main(["promote", "defender_07"]) == 0
    assert cli.main(["demote", "defender_07"]) == 0
    login(client)
    assert client.get("/api/academy/lessons/brute-force").status_code == 403
    assert cli.main(["promote", "nobody"]) == 1
