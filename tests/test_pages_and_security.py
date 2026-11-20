"""Tests for pages, security headers and the level rules."""

from app.gamification.levels import LEVEL_THRESHOLDS, progress_for_xp
from tests.conftest import register


def test_home_redirects_anonymous_visitors_to_login(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_login_and_register_pages_render(client):
    assert "Sign in" in client.get("/login").text
    assert "Create your account" in client.get("/register").text


def test_new_player_is_sent_to_onboarding_first(client):
    register(client)
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/onboarding"
    page = client.get("/onboarding")
    assert "Welcome to CyberGuard" in page.text
    assert "Cyber Rookie" in page.text


def test_admin_menu_hidden_from_trainees(client):
    register(client)
    assert "Admin Panel" not in client.get("/").text


def test_security_headers_are_set(client):
    headers = client.get("/login").headers
    assert "script-src 'self'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "SAMEORIGIN"


def test_unknown_page_shows_styled_404(client):
    response = client.get("/does-not-exist")
    assert response.status_code == 404
    assert "Page not found" in response.text


def test_unknown_api_path_returns_json_404(client):
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.json()["detail"] == "Not Found"


def test_health_endpoint(client):
    assert client.get("/api/health").json()["database"] == "ok"


def test_level_thresholds_match_the_blueprint():
    assert LEVEL_THRESHOLDS == (0, 300, 750, 1350, 2100, 3000, 4050, 5250, 6600, 8100)


def test_level_progress():
    assert progress_for_xp(0).rank_title == "Cyber Rookie"
    p = progress_for_xp(420)
    assert (p.level, p.xp_into_level, p.xp_for_next) == (2, 120, 450)
    top = progress_for_xp(99999)
    assert top.level == 10 and top.rank_title == "Cyber Legend" and top.percent == 100
