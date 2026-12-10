"""
Phase 2 tests: the reward engine, onboarding, streaks, notifications and the dashboard.

The most important promise: a reward can NEVER be claimed twice.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.gamification.rewards import award, compute_streak, record_activity
from app.models import ActivityDay, Notification, User, UserBadge, XPLedger
from tests.conftest import complete_onboarding, csrf_headers, register


def _user(db):
    return db.scalar(select(User))


def test_onboarding_awards_first_login_badge_once(client, db_session_factory):
    register(client)
    first = complete_onboarding(client).json()["reward"]
    assert first["xp"] == 50 and first["coins"] == 10
    assert first["badges"][0]["code"] == "first-login"

    # Replaying the request (double-click, script, edited JavaScript) pays nothing more.
    second = complete_onboarding(client, avatar_key="cipher").json()["reward"]
    assert second["xp"] == 0 and second["badges"] == []

    with db_session_factory() as db:
        user = _user(db)
        assert user.profile.total_xp == 50
        assert user.profile.coins == 10
        assert user.profile.avatar_key == "cipher"  # the avatar CAN still be changed
        assert db.scalar(select(func.count()).select_from(UserBadge)) == 1
        assert db.scalar(select(func.count()).select_from(XPLedger)) == 1


def test_unknown_avatar_is_rejected(client):
    register(client)
    assert complete_onboarding(client, avatar_key="hacker-cat").status_code == 422


def test_ledger_blocks_duplicate_source_keys(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        user = _user(db)
        assert award(db, user, "test:once", xp=40, coins=5, reason="test").xp == 40
        assert award(db, user, "test:once", xp=40, coins=5, reason="test").xp == 0
        db.commit()
        assert user.profile.total_xp == 40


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


def test_streak_counts_consecutive_days_and_pays_milestone(client, db_session_factory):
    register(client)
    start = datetime(2026, 11, 10, 6, 0, tzinfo=timezone.utc)
    with db_session_factory() as db:
        user = _user(db)
        for day in range(3):
            record_activity(db, user, now=start + timedelta(days=day))
        db.commit()
        assert user.profile.current_streak == 3
        keys = db.scalars(select(XPLedger.source_key)).all()
        assert "streak:3" in keys  # the 3-day milestone was paid exactly once
        # A missed day resets the count.
        today = (start + timedelta(days=4)).date()
        assert compute_streak(db, user.id, today) == 0


def test_streak_uses_local_day_not_utc(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        user = _user(db)
        # 20:00 UTC is 01:30 the next day in India (Asia/Kolkata).
        record_activity(db, user, now=datetime(2026, 11, 10, 20, 0, tzinfo=timezone.utc))
        db.commit()
        day = db.scalar(select(ActivityDay.day))
        assert day.isoformat() == "2026-11-11"


def test_dashboard_returns_real_data(client):
    register(client)
    complete_onboarding(client)
    data = client.get("/api/dashboard").json()
    player = data["player"]
    assert player["total_xp"] == 50 and player["coins"] == 10
    assert player["level"] == 1 and player["streak"] == 1
    assert player["avatar"]["key"] == "netrunner"
    assert data["weekly_xp"][-1]["xp"] == 50
    assert len(data["weekly_xp"]) == 7
    assert data["achievements"]["earned_count"] == 1
    assert data["recent_activity"][0]["reason"] == "Badge earned: First Login"
    assert data["leaderboard"][0]["is_you"] is True
    assert data["modules"]["missions"]["live"] is True
    assert data["modules"]["simulation"]["live"] is True  # the Attack Simulation Lab
    assert data["modules"]["achievements"]["live"] is False  # still to come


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


def test_notifications_can_be_read(client):
    register(client)
    complete_onboarding(client)
    data = client.get("/api/notifications").json()
    assert data["unread"] >= 1
    assert data["items"][0]["title"].startswith("Badge earned")
    client.post("/api/notifications/read-all", headers=csrf_headers(client))
    assert client.get("/api/notifications").json()["unread"] == 0


def test_there_is_no_endpoint_to_add_xp(client):
    register(client)
    for path in ["/api/xp", "/api/rewards", "/api/award", "/api/profile/xp"]:
        response = client.post(path, json={"xp": 9999}, headers=csrf_headers(client))
        assert response.status_code in (404, 405)


def test_onboarded_player_sees_dashboard(client):
    register(client)
    complete_onboarding(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "defender_07" in page.text
    assert client.get("/onboarding", follow_redirects=False).status_code == 303


def test_api_datetimes_carry_utc_offset(client):
    """SQLite drops time zones; UTCDateTime must put UTC back so browsers show correct times."""
    register(client)
    complete_onboarding(client)
    at = client.get("/api/dashboard").json()["recent_activity"][0]["at"]
    assert at.endswith("+00:00") or at.endswith("Z")


def test_dashboard_shows_next_streak_bonus(client):
    register(client)
    complete_onboarding(client)
    streak = client.get("/api/dashboard").json()["next_reward"]["streak"]
    assert streak == {"days": 3, "xp": 50, "coins": 10, "remaining": 2}
