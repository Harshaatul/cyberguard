"""
Sandbox registry.

A sandbox is a small, safe simulation a lesson step can open. Each one is a module with
    run(inputs: dict, mode: str, *, panel: dict, check: dict) -> dict
that returns what to show the learner plus an "achieved" list of goals reached.
The step checker compares "achieved" with the step's secret goal.

To add a sandbox: write a module here and add it to SANDBOXES.
"""

from app.academy.sandboxes import brute_force, crypto_lab, password_lab, sqli_login, xss_comment

SANDBOXES = {
    "sqli_login": sqli_login.run,
    "xss_comment": xss_comment.run,
    "brute_force": brute_force.run,
    "crypto_lab": crypto_lab.run,
    "password_lab": password_lab.run,
}
