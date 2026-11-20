"""
Authentication tests. Run all tests with:  pytest -v

Each test name says what it proves. If one fails, its name tells you which promise broke.
"""

from sqlalchemy import select

from app.models import AuditLog, User
from tests.conftest import csrf_headers, register


def test_register_creates_account_and_logs_in(client):
    response = register(client)
    assert response.status_code == 201
    body = response.json()
    assert body["username"] == "defender_07"
    assert body["role"] == "trainee"
    assert body["profile"]["level"] == 1
    assert body["profile"]["rank_title"] == "Cyber Rookie"
    assert body["profile"]["xp_for_next"] == 300
    # Logged in straight away: /me works.
    assert client.get("/api/auth/me").status_code == 200


def test_password_is_stored_as_argon2_hash(client, db_session_factory):
    register(client, password="Str0ng-pass-phrase")
    with db_session_factory() as db:
        user = db.scalar(select(User))
        assert user.password_hash.startswith("$argon2id$")
        assert "Str0ng-pass-phrase" not in user.password_hash


def test_login_cookie_is_httponly_and_samesite(client):
    response = register(client)
    cookie = response.headers["set-cookie"].lower()
    assert "cg_access=" in cookie
    assert "httponly" in cookie
    assert "samesite=lax" in cookie


def test_duplicate_username_is_rejected_case_insensitively(client):
    register(client, username="Neo_1")
    response = register(client, username="neo_1", email="other@example.com")
    assert response.status_code == 409
    assert "username" in response.json()["detail"]


def test_weak_passwords_are_rejected(client):
    for weak in ["short1", "onlyletterslong", "1234567890123"]:
        response = register(client, password=weak)
        assert response.status_code == 422, weak


def test_password_containing_username_is_rejected(client):
    response = register(client, username="trinity", password="trinity12345")
    assert response.status_code == 422


def test_login_with_username_or_email(client):
    register(client)
    client.post("/api/auth/logout", headers=csrf_headers(client))
    for login in ["defender_07", "DEF@example.com"]:
        response = client.post("/api/auth/login", json={"login": login, "password": "Str0ng-pass-phrase"},
                               headers=csrf_headers(client))
        assert response.status_code == 200, login


def test_wrong_password_and_unknown_user_give_the_same_message(client):
    register(client)
    client.post("/api/auth/logout", headers=csrf_headers(client))
    wrong = client.post("/api/auth/login", json={"login": "defender_07", "password": "nope"},
                        headers=csrf_headers(client))
    unknown = client.post("/api/auth/login", json={"login": "ghost", "password": "nope"},
                          headers=csrf_headers(client))
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"]


def test_brute_force_is_blocked_after_five_failures(client):
    register(client)
    client.post("/api/auth/logout", headers=csrf_headers(client))
    statuses = [
        client.post("/api/auth/login", json={"login": "defender_07", "password": f"guess{i}"},
                    headers=csrf_headers(client)).status_code
        for i in range(6)
    ]
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429
    # Even the right password is refused while blocked.
    blocked = client.post("/api/auth/login", json={"login": "defender_07", "password": "Str0ng-pass-phrase"},
                          headers=csrf_headers(client))
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_failed_logins_are_audited(client, db_session_factory):
    register(client)
    client.post("/api/auth/login", json={"login": "defender_07", "password": "bad"},
                headers=csrf_headers(client))
    with db_session_factory() as db:
        actions = [log.action for log in db.scalars(select(AuditLog))]
    assert "auth.register" in actions
    assert "auth.login.failed" in actions


def test_post_without_csrf_header_is_forbidden(client):
    response = client.post("/api/auth/register",
                           json={"username": "x_user", "email": "x@example.com", "password": "Str0ng-pass-1"})
    assert response.status_code == 403


def test_me_requires_login(client):
    assert client.get("/api/auth/me").status_code == 401


def test_logout_ends_the_session(client):
    register(client)
    client.post("/api/auth/logout", headers=csrf_headers(client))
    assert client.get("/api/auth/me").status_code == 401


def test_password_change_invalidates_old_tokens(client):
    register(client)
    old_token = client.cookies.get("cg_access")
    response = client.post("/api/auth/change-password",
                           json={"current_password": "Str0ng-pass-phrase", "new_password": "N3w-secure-phrase"},
                           headers=csrf_headers(client))
    assert response.status_code == 200
    # This browser got a fresh token and is still logged in.
    assert client.get("/api/auth/me").status_code == 200
    # A stolen copy of the OLD token no longer works.
    client.cookies.set("cg_access", old_token)
    assert client.get("/api/auth/me").status_code == 401


def test_change_password_needs_the_current_password(client):
    register(client)
    response = client.post("/api/auth/change-password",
                           json={"current_password": "wrong-one-123", "new_password": "N3w-secure-phrase"},
                           headers=csrf_headers(client))
    assert response.status_code == 400


def test_trainee_cannot_use_admin_api(client):
    register(client)
    assert client.get("/api/admin/health").status_code == 403


def test_admin_can_use_admin_api(client, db_session_factory):
    register(client)
    with db_session_factory() as db:
        user = db.scalar(select(User))
        user.role = "admin"
        db.commit()
    # The role is read from the database on each request, so no re-login is needed.
    response = client.get("/api/admin/health")
    assert response.status_code == 200
    assert response.json()["admins"] == 1


def test_tampered_token_is_rejected(client):
    register(client)
    token = client.cookies.get("cg_access")
    client.cookies.set("cg_access", token[:-4] + "AAAA")
    assert client.get("/api/auth/me").status_code == 401
