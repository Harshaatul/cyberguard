"""
Path 5 (Security Operations): the seven SOC lessons, the catalogue, and the three new sandboxes:
siem_rule, ir_decisions and vuln_priority. (Terminal steps are run by test_attack_lessons.py.)
"""

import json
from itertools import product

import pytest

from app.academy.content import ACADEMY_DIR
from app.academy.sandboxes import SANDBOXES, ir_decisions, siem_rule, vuln_priority

SOC_LESSONS = ("what-is-a-soc", "security-event-monitoring", "log-analysis",
               "threat-classification", "incident-response", "risk-assessment", "security-reporting")


def lesson(slug):
    return json.loads((ACADEMY_DIR / "lessons" / f"{slug}.json").read_text(encoding="utf-8"))


def test_path_five_is_complete_with_a_badge():
    catalogue = json.loads((ACADEMY_DIR / "catalogue.json").read_text(encoding="utf-8"))
    soc = next(p for p in catalogue["paths"] if p["slug"] == "security-operations")
    listed = [slug for chapter in soc["course"]["chapters"] for slug in chapter["lessons"]]
    assert listed == list(SOC_LESSONS)
    assert all(not chapter.get("planned") and chapter.get("quiz") for chapter in soc["course"]["chapters"])
    badges = json.loads((ACADEMY_DIR.parent / "badges.json").read_text(encoding="utf-8"))["badges"]
    assert next(b for b in badges if b["code"] == soc["course"]["badge"])["criteria_params"] == {"course": soc["course"]["slug"]}


def test_no_path_has_planned_lessons_left():
    catalogue = json.loads((ACADEMY_DIR / "catalogue.json").read_text(encoding="utf-8"))
    for path in catalogue["paths"]:
        assert all(not chapter.get("planned") for chapter in path["course"]["chapters"]), path["slug"]


@pytest.mark.parametrize("slug", SOC_LESSONS)
def test_every_soc_lesson_has_the_six_stages(slug):
    stages = [step["stage"] for step in lesson(slug)["steps"]]
    assert stages == ["story", "how", "watch", "try", "detect", "defend"]


def test_siem_rule_needs_ip_grouping_a_long_window_and_a_sensible_threshold():
    run = SANDBOXES["siem_rule"]
    winners = [(g, w, t) for g, w, t in product(siem_rule.GROUPS, siem_rule.WINDOWS, siem_rule.THRESHOLDS)
               if run({"group": g, "window": w, "threshold": t}, "configure")["achieved"] == ["rule_tuned"]]
    assert winners == [("ip", 10, 5), ("ip", 60, 5)]
    old = run({"group": "user", "window": 1, "threshold": 10}, "configure")  # the rule from the story
    assert old["caught"] == 1 and old["false_alarms"] == 0
    assert run({"group": "ip", "window": 10, "threshold": 3}, "configure")["false_alarms"] == 1
    assert run({"group": "admin", "window": "x", "threshold": None}, "configure")["rule"].startswith("Alert when one account")


def test_ir_decisions_reward_only_good_practice_and_hide_answers():
    run = SANDBOXES["ir_decisions"]
    best = {d[0]: d[4] for d in ir_decisions.DECISIONS}
    assert run({"answers": best}, "configure")["achieved"] == ["incident_handled"]
    for did in best:
        for option in "abc":
            if option != best[did]:
                assert run({"answers": {**best, did: option}}, "configure")["achieved"] == []
    assert run({"answers": "nope"}, "configure")["good"] == 0
    public = json.dumps(ir_decisions.public_decisions())
    assert "Right." not in public and "correct" not in public
    panel = next(s["panel"] for s in lesson("incident-response")["steps"] if s["key"] == "try")
    assert panel["decisions"] == ir_decisions.public_decisions()


def test_vuln_priority_is_about_risk_not_cvss():
    run = SANDBOXES["vuln_priority"]
    assert run({"chosen": ["php", "portal", "mysql"]}, "configure")["achieved"] == ["prioritised"]
    by_cvss = sorted(vuln_priority.FINDINGS, key=lambda f: f[3], reverse=True)[:3]
    assert run({"chosen": [f[0] for f in by_cvss]}, "configure")["achieved"] == []   # CVSS alone picks the test VM
    assert run({"chosen": ["php", "portal"]}, "configure")["rows"] == []              # exactly three, please
    assert run({"chosen": ["php", "php", "portal", "mysql", "bogus"]}, "configure")["achieved"] == ["prioritised"]
