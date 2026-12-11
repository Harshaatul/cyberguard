"""
Reward engine tests: the XP ledger, levels and ranks, coins, notifications and the dashboard.

The most important promise: a reward can NEVER be claimed twice.
"""

from sqlalchemy import func, select

from app.gamification.rewards import award
from app.models import Notification, User, XPLedger
from tests.conftest import csrf_headers, register


def _user(db):
    return db.scalar(select(User))


def test_ledger_blocks_duplicate_source_keys(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        user = _user(db)
        assert award(db, user, "test:once", xp=40, coins=5, reason="test").xp == 40
        assert award(db, user, "test:once", xp=40, coins=5, reason="test").xp == 0
        db.commit()
        assert user.profile.total_xp == 40 and user.profile.coins == 5
        assert db.scalar(select(func.count()).select_from(XPLedger)) == 1


def test_level_up_creates_notification(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        user = _user(db)
        summary = award(db, user, "test:big", xp=320, reason="test")
        db.commit()
        assert summary.leveled_up and summary.level_after == 2
        assert summary.rank_title == "Digital Explorer"
        titles = db.scalars(select(Notification.title)).all()
        assert "Level 2 reached" in titles


def test_negative_xp_is_refused(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        try:
            award(db, _user(db), "test:neg", xp=-10, reason="cheat")
        except ValueError:
            return
    raise AssertionError("negative XP should raise")


def _earn(db_session_factory, xp=50, coins=10, key="test:first"):
    with db_session_factory() as db:
        award(db, _user(db), key, xp=xp, coins=coins, reason="Lesson completed: test")
        db.commit()


def test_dashboard_returns_real_data(client, db_session_factory):
    register(client)
    _earn(db_session_factory)
    data = client.get("/api/dashboard").json()
    player = data["player"]
    assert player["total_xp"] == 50 and player["coins"] == 10
    assert player["level"] == 1
    assert data["weekly_xp"][-1]["xp"] == 50
    assert len(data["weekly_xp"]) == 7
    assert data["recent_activity"][0]["reason"] == "Lesson completed: test"
    assert data["leaderboard"][0]["is_you"] is True
    assert data["modules"]["simulation"]["live"] is True  # the Attack Simulation Lab
    # Removed features stay removed.
    assert "missions" not in data["modules"] and "achievements" not in data["modules"]
    assert "streak" not in player and "avatar" not in player


def test_leaderboard_orders_by_xp(client, db_session_factory):
    register(client, username="alpha_1", email="a@example.com")
    client.post("/api/auth/logout", headers=csrf_headers(client))
    register(client, username="bravo_2", email="b@example.com")
    with db_session_factory() as db:
        alpha = db.scalar(select(User).where(User.username == "alpha_1"))
        award(db, alpha, "test:lead", xp=120, reason="test")
        db.commit()
    board = client.get("/api/dashboard").json()["leaderboard"]
    assert [row["name"] for row in board] == ["alpha_1", "bravo_2"]
    assert board[1]["is_you"] and board[1]["position"] == 2


def test_notifications_can_be_read(client, db_session_factory):
    register(client)
    _earn(db_session_factory, xp=320)  # enough for level 2, which sends a notification
    data = client.get("/api/notifications").json()
    assert data["unread"] >= 1
    assert data["items"][0]["title"] == "Level 2 reached"
    client.post("/api/notifications/read-all", headers=csrf_headers(client))
    assert client.get("/api/notifications").json()["unread"] == 0


def test_there_is_no_endpoint_to_add_xp(client):
    register(client)
    for path in ["/api/xp", "/api/rewards", "/api/award", "/api/profile/xp"]:
        response = client.post(path, json={"xp": 9999}, headers=csrf_headers(client))
        assert response.status_code in (404, 405)


def test_new_player_goes_straight_to_the_dashboard(client):
    register(client)
    page = client.get("/", follow_redirects=False)
    assert page.status_code == 200
    assert "defender_07" in page.text
    for removed in ("/onboarding", "/missions", "/api/missions/daily"):
        assert client.get(removed, follow_redirects=False).status_code == 404


def test_api_datetimes_carry_utc_offset(client, db_session_factory):
    """SQLite drops time zones; UTCDateTime must put UTC back so browsers show correct times."""
    register(client)
    _earn(db_session_factory)
    at = client.get("/api/dashboard").json()["recent_activity"][0]["at"]
    assert at.endswith("+00:00") or at.endswith("Z")
