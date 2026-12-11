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


def test_static_files_are_revalidated_after_updates(client):
    """After an update the browser must not run old JavaScript from its cache."""
    first = client.get("/static/js/pages/dashboard.js")
    assert first.status_code == 200 and first.headers["cache-control"] == "no-cache"
    again = client.get("/static/js/pages/dashboard.js", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 304  # unchanged: nothing is downloaded again


def test_pages_link_versioned_static_files(client):
    """A changed JS/CSS file gets a new address, so browsers cannot reuse an old cached copy."""
    import re
    from app.templating import ASSET_VERSION
    html = client.get("/login").text
    assert f"/static/v-{ASSET_VERSION}/js/pages/login.js" in html
    assert not re.search(r'(src|href)="/static/(js|css)/', html)  # nothing unversioned left
    current = client.get(f"/static/v-{ASSET_VERSION}/js/pages/dashboard.js")
    assert current.status_code == 200 and "renderPlayer" in current.text
    # A tab opened before an update asks for an older version: it still loads.
    assert client.get("/static/v-0123456789/js/core/api.js").status_code == 200
    assert client.get(f"/static/v-{ASSET_VERSION}/js/../../main.py").status_code == 404
