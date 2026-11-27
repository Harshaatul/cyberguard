"""
Path 3 (Web Application Security): the seven lessons, the catalogue, and the three new sandboxes:
cookie_flags, login_flaws and input_rules. (Terminal steps are run by test_attack_lessons.py.)
"""

import json

import pytest

from app.academy.content import ACADEMY_DIR
from app.academy.sandboxes import SANDBOXES, input_rules, login_flaws

WEB_LESSONS = ("how-websites-work", "http-requests-and-responses", "https-and-tls", "cookies-and-sessions",
               "authentication-vulnerabilities", "input-validation", "secure-coding")


def lesson(slug):
    return json.loads((ACADEMY_DIR / "lessons" / f"{slug}.json").read_text(encoding="utf-8"))


def test_path_three_is_complete_with_a_badge():
    catalogue = json.loads((ACADEMY_DIR / "catalogue.json").read_text(encoding="utf-8"))
    web = next(p for p in catalogue["paths"] if p["slug"] == "web-security")
    listed = [slug for chapter in web["course"]["chapters"] for slug in chapter["lessons"]]
    assert listed == list(WEB_LESSONS)
    assert all(not chapter.get("planned") and chapter.get("quiz") for chapter in web["course"]["chapters"])
    badges = json.loads((ACADEMY_DIR.parent / "badges.json").read_text(encoding="utf-8"))["badges"]
    badge = next(b for b in badges if b["code"] == web["course"]["badge"])
    assert badge["criteria_params"] == {"course": web["course"]["slug"]}


@pytest.mark.parametrize("slug", WEB_LESSONS)
def test_every_web_lesson_has_the_six_stages(slug):
    stages = [step["stage"] for step in lesson(slug)["steps"]]
    assert stages == ["story", "how", "watch", "try", "detect", "defend"]


def test_cookie_sandbox_wants_lax_not_strict():
    run = SANDBOXES["cookie_flags"]
    best = {"httponly": True, "secure": True, "samesite": "Lax", "lifetime": "30m"}
    result = run(best, "configure")
    assert result["achieved"] == ["cookie_secure"]
    assert "HttpOnly" in result["header"] and "SameSite=Lax" in result["header"] and "Max-Age" not in result["header"]
    strict = run({**best, "samesite": "Strict"}, "configure")
    assert strict["achieved"] == [] and strict["passed"] == 5  # secure, but the email link logs people out
    for weaker in ({"httponly": False}, {"secure": False}, {"samesite": "None"}, {"lifetime": "30d"}):
        assert run({**best, **weaker}, "configure")["achieved"] == []
    assert run({"httponly": "yes", "samesite": "Bogus"}, "configure")["header"].endswith("SameSite=None")


def test_login_flaws_leaks_only_in_the_vulnerable_version():
    run = SANDBOXES["login_flaws"]
    real, fake = "Ravi", "anita"
    leak, nothing = run({"username": real}, "vulnerable"), run({"username": fake}, "vulnerable")
    assert leak["achieved"] == ["user_found"] and nothing["achieved"] == []
    assert leak["message"] != nothing["message"] and leak["time_ms"] > 10 * nothing["time_ms"]

    fixed_real, fixed_fake = run({"username": real}, "safe"), run({"username": fake}, "safe")
    assert fixed_real["message"] == fixed_fake["message"] == login_flaws.SAFE_MESSAGE
    assert abs(fixed_real["time_ms"] - fixed_fake["time_ms"]) <= 2
    assert fixed_real["exists"] is None and fixed_real["achieved"] == ["leak_closed"]
    assert run({"username": "  "}, "vulnerable")["achieved"] == []
    assert any(name in login_flaws.STAFF for name in login_flaws.CANDIDATES)


def test_input_rules_only_allow_lists_pass_everything():
    run = SANDBOXES["input_rules"]
    allow = {field: "allow" for field in input_rules.FIELDS}
    assert run({"rules": allow}, "configure")["achieved"] == ["rules_correct"]
    for field in input_rules.FIELDS:  # a block-list on any one field lets an attack through
        assert run({"rules": {**allow, field: "block"}}, "configure")["achieved"] == []
    nothing = run({"rules": "nonsense"}, "configure")
    assert nothing["passed"] == sum(1 for t in input_rules.TESTS if t[3])  # accepts everything: only good inputs pass


def test_input_rules_panel_matches_the_server_fields():
    panel = next(s["panel"] for s in lesson("input-validation")["steps"] if s["key"] == "try")
    assert [f["id"] for f in panel["fields"]] == list(input_rules.FIELDS)
    assert all([r[0] for r in f["rules"]] == ["none", "block", "allow"] for f in panel["fields"])
