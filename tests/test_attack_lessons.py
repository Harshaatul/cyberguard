"""
Path 4 attack lessons (DDoS, Phishing, Malware, Man-in-the-Middle): content, sandboxes and terminal steps.
"""

import json

import pytest

from app.academy.content import ACADEMY_DIR
from app.academy.sandboxes import SANDBOXES
from app.cgos.checks import matches
from tests.test_cgos import Box, machine  # noqa: F401  (the machine fixture)

NEW_LESSONS = ("ddos-attacks", "phishing", "malware-concepts", "man-in-the-middle")


def lesson(slug):
    return json.loads((ACADEMY_DIR / "lessons" / f"{slug}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("slug", NEW_LESSONS)
def test_every_lesson_has_the_six_stages(slug):
    stages = [step["stage"] for step in lesson(slug)["steps"]]
    assert stages == ["story", "how", "watch", "try", "detect", "defend"]


def test_path_four_has_no_planned_lessons_left():
    catalogue = json.loads((ACADEMY_DIR / "catalogue.json").read_text(encoding="utf-8"))
    attacks = next(p for p in catalogue["paths"] if p["slug"] == "common-attacks")
    assert all(not chapter.get("planned") for chapter in attacks["course"]["chapters"])


def test_terminal_steps_complete_with_their_last_hint(machine):  # noqa: F811
    """Each terminal step's last hint is the full command; running it must complete the step."""
    for slug in NEW_LESSONS:
        for step in lesson(slug)["steps"]:
            panel = step.get("panel") or {}
            if panel.get("type") != "terminal":
                continue
            box = Box(machine)
            box.cwd = panel["cwd"]
            command = panel["hints"][-1].split("Full command:", 1)[1].strip()
            result = box.run(command)
            assert any(matches(step["check"], p) for p in result.pipelines), (slug, step["key"], result.text[:400])


def test_ddos_sandbox_goals():
    run = SANDBOXES["ddos_sim"]
    assert run({"bots": 50}, "vulnerable")["achieved"] == []          # a small botnet is not enough
    assert run({"bots": 5000}, "vulnerable")["achieved"] == ["service_down"]
    for useless in (["block_ip"], ["rate_limit"], ["block_ip", "rate_limit"]):
        assert run({"bots": 5000, "defences": useless}, "safe")["achieved"] == []
    assert run({"bots": 5000, "defences": ["ddos_service"]}, "safe")["achieved"] == ["service_survived"]
    assert run({"bots": "lots", "defences": "everything"}, "safe")["bots"] == 500  # bad input is ignored


def test_phishing_sandbox_needs_every_flag_and_no_false_alarms():
    run = SANDBOXES["phish_inspector"]
    red = ["from", "subject", "greeting", "link", "attachment"]
    assert run({"flags": red}, "vulnerable")["achieved"] == ["all_flags_found"]
    assert run({"flags": red[:-1]}, "vulnerable")["achieved"] == []
    assert run({"flags": red + ["footer"]}, "vulnerable")["achieved"] == []
    assert run({"flags": "not-a-list"}, "vulnerable")["found"] == 0


def test_mitm_sandbox():
    run = SANDBOXES["mitm_wifi"]
    assert run({"network": "twin", "scheme": "http"}, "vulnerable")["achieved"] == ["credentials_captured"]
    assert run({"network": "twin", "scheme": "https"}, "vulnerable")["captured"] is False
    assert run({"network": "official", "scheme": "http"}, "vulnerable")["packets"] == []
    safe = run({"network": "twin", "scheme": "http"}, "safe")
    assert safe["achieved"] == ["strip_blocked"] and safe["captured"] is False
