"""
Sessions (report FR 3.2.1): 30-minute inactivity timeout, logout, sessions list,
administrator password reset with a forced change, and the 0-100 risk score.
"""

from datetime import timedelta

from sqlalchemy import select

from app.cli import main as cli
from app.ml.predict import risk_level, risk_score
from app.models.user import User, UserSession
from app.services import session_service
from tests.conftest import complete_onboarding, csrf_headers, register


def signed_in(client):
    register(client)
    complete_onboarding(client)
    return client


def age_sessions(db_session_factory, minutes: int) -> None:
    """Pretend the last activity happened `minutes` ago."""
    with db_session_factory() as db:
        for session in db.scalars(select(UserSession)):
            session.last_seen_at -= timedelta(minutes=minutes)
            session.created_at -= timedelta(minutes=minutes)
        db.commit()


def test_login_creates_a_session_and_stores_only_a_hash(client, db_session_factory):
    signed_in(client)
    with db_session_factory() as db:
        sessions = list(db.scalars(select(UserSession)))
    assert len(sessions) == 1 and len(sessions[0].key_hash) == 64
    token = client.cookies.get("cg_access")
    assert sessions[0].key_hash not in token
    body = client.get("/api/auth/sessions").json()
    assert body["idle_minutes"] == 30 and body["sessions"][0]["current"] is True


def test_session_ends_after_30_idle_minutes(client, db_session_factory):
    signed_in(client)
    age_sessions(db_session_factory, 29)
    assert client.get("/api/auth/me").status_code == 200  # 29 minutes: still fine, and refreshed
    age_sessions(db_session_factory, 31)
    assert client.get("/api/auth/me").status_code == 401
    with db_session_factory() as db:
        assert db.scalar(select(UserSession)).revoke_reason == "idle"
    page = client.get("/", follow_redirects=False)
    assert page.headers["location"] == "/login?expired=1"
    assert "without activity" in client.get("/login?expired=1").text


def test_background_polling_does_not_keep_a_session_alive(client, db_session_factory):
    signed_in(client)
    age_sessions(db_session_factory, 20)
    with db_session_factory() as db:
        before = db.scalar(select(UserSession)).last_seen_at
    client.get("/api/auth/me", headers={"X-CG-Background": "1"})
    with db_session_factory() as db:
        assert db.scalar(select(UserSession)).last_seen_at == before
    client.get("/api/auth/me")
    with db_session_factory() as db:
        assert db.scalar(select(UserSession)).last_seen_at > before


def test_logout_ends_the_session_even_if_the_token_is_kept(client, db_session_factory):
    signed_in(client)
    token = client.cookies.get("cg_access")
    client.post("/api/auth/logout", headers=csrf_headers(client))
    client.cookies.set("cg_access", token)  # someone kept a copy of the cookie
    assert client.get("/api/auth/me").status_code == 401
    with db_session_factory() as db:
        assert db.scalar(select(UserSession)).revoke_reason == "logout"


def test_end_other_sessions(client, db_session_factory):
    signed_in(client)
    first = client.cookies.get("cg_access")
    client.cookies.clear()
    client.get("/login")
    client.post("/api/auth/login", json={"login": "defender_07", "password": "Str0ng-pass-phrase"},
                headers=csrf_headers(client))
    assert len(client.get("/api/auth/sessions").json()["sessions"]) == 2
    result = client.post("/api/auth/sessions/end-others", headers=csrf_headers(client)).json()
    assert result["message"] == "Signed out 1 other session."
    client.cookies.set("cg_access", first)
    assert client.get("/api/auth/me").status_code == 401


def test_old_tokens_without_a_session_are_refused(client, db_session_factory):
    import jwt
    from app.config import get_settings
    signed_in(client)
    payload = jwt.decode(client.cookies.get("cg_access"), options={"verify_signature": False})
    payload.pop("sid")
    client.cookies.set("cg_access", jwt.encode(payload, get_settings().secret_key, algorithm="HS256"))
    assert client.get("/api/auth/me").status_code == 401


def test_admin_password_reset_forces_a_new_password(client, db_session_factory, capsys, monkeypatch):
    import app.cli as cli_module
    signed_in(client)
    monkeypatch.setattr(cli_module, "SessionLocal", db_session_factory)
    assert cli(["reset-password", "defender_07"]) == 0
    temporary = capsys.readouterr().out.split("defender_07':")[1].split()[0]
    assert client.get("/api/auth/me").status_code == 401  # signed out everywhere

    client.cookies.clear()
    client.get("/login")
    login = client.post("/api/auth/login", json={"login": "defender_07", "password": temporary},
                        headers=csrf_headers(client))
    assert login.json()["must_change_password"] is True
    # Nothing else works until the password is changed.
    assert client.get("/api/dashboard").status_code == 403
    assert client.get("/academy", follow_redirects=False).headers["location"] == "/account?change=required"
    assert client.get("/account").status_code == 200

    changed = client.post("/api/auth/change-password", headers=csrf_headers(client),
                          json={"current_password": temporary, "new_password": "Brand-new-pass-77"})
    assert changed.status_code == 200
    assert client.get("/api/auth/me").json()["must_change_password"] is False
    assert client.get("/academy").status_code == 200
    with db_session_factory() as db:
        user = db.scalar(select(User))
        reasons = {s.revoke_reason for s in db.scalars(select(UserSession))}
    assert not user.must_change_password and "password_reset" in reasons


def test_risk_score_bands_and_formula():
    info = {"normal_ranges": {"tgt_rps": {"p95": 10.0}}}
    values = {"src_failed_logins": 0, "tgt_rps": 5.0}
    assert risk_level(85) == "Critical" and risk_level(60) == "High"
    assert risk_level(59) == "Medium" and risk_level(39) == "Low"
    assert risk_score("sqli", 1.0, values, info) == 95
    assert risk_score("xss", 0.5, values, info) == 40
    assert risk_score("normal", 0.9, values, info) <= 39  # Normal never goes above Low
    flood = risk_score("ddos", 0.9, {**values, "tgt_rps": 100.0}, info)
    assert flood == 93 and risk_level(flood) == "Critical"


def test_session_service_view_marks_the_current_session(db_session_factory):
    with db_session_factory() as db:
        user = User(username="x_user", email="x@example.com", password_hash="h")
        db.add(user)
        db.flush()
        session_service.start_session(db, user, "127.0.0.1", "pytest")
        db.commit()
        active = session_service.active(db, user.id)
        assert session_service.view(active[0], active[0].id)["current"] is True
