"""
SIEM rule sandbox: the learner writes one detection rule for failed logins,

    alert when  [failed logins]  grouped by  [source IP | account]  reach  [N]  within  [window]

and the server replays six recorded situations against it: three attacks it must catch and three
normal situations it must stay quiet for. Counts are fixed numbers taken from each scenario, so the
result is the same every time.

The rule that passes groups by source IP (so password spraying across many accounts is seen as one
attacker), uses a window of 10 or 60 minutes (so the slow guesser is caught), and a threshold of 5
(above normal typing mistakes).
"""

THRESHOLDS = (3, 5, 10, 20)
WINDOWS = (1, 10, 60)          # minutes
GROUPS = ("ip", "user")

# (id, title, is it an attack?, {group: {window: highest count of failures in any such window}}, why)
SCENARIOS = [
    ("fast", "Fast brute force: 203.0.113.77 tries 412 passwords for neha in 18 minutes", True,
     {"ip": {1: 23, 10: 230, 60: 412}, "user": {1: 23, 10: 230, 60: 412}},
     "Any sensible rule catches a flood like this."),
    ("slow", "Slow guesser: 192.0.2.200 tries root 9 times, about one every 30 seconds", True,
     {"ip": {1: 2, 10: 9, 60: 9}, "user": {1: 2, 10: 9, 60: 9}},
     "Spread out on purpose. A 1-minute window never sees more than 2 failures."),
    ("spray", "Password spraying: 198.51.100.200 tries one password on 25 accounts in 10 minutes", True,
     {"ip": {1: 3, 10: 25, 60: 25}, "user": {1: 1, 10: 1, 60: 1}},
     "Each account fails only once, so counting per account sees nothing. Count per source IP."),
    ("typo", "Priya mistypes her password twice, then logs in", False,
     {"ip": {1: 2, 10: 2, 60: 2}, "user": {1: 2, 10: 2, 60: 2}},
     "Everyone mistypes. Two failures must never wake the night shift."),
    ("office", "40 staff behind the office's one public IP make 6 typos over the morning", False,
     {"ip": {1: 1, 10: 2, 60: 3}, "user": {1: 1, 10: 1, 60: 1}},
     "Many people share one address through NAT. Spread over hours, this is normal."),
    ("phone", "Rahul changed his password; his phone's mail app retries the old one 4 times", False,
     {"ip": {1: 4, 10: 4, 60: 4}, "user": {1: 4, 10: 4, 60: 4}},
     "A classic false positive after a password change. Worth a ticket, not an alert."),
]


def _choice(value, options, default):
    try:
        value = type(options[0])(value)
    except (TypeError, ValueError):
        return default
    return value if value in options else default


def run(inputs: dict, mode: str, **_ctx) -> dict:
    threshold = _choice(inputs.get("threshold"), THRESHOLDS, 3)
    window = _choice(inputs.get("window"), WINDOWS, 1)
    group = inputs.get("group") if inputs.get("group") in GROUPS else "user"

    results = []
    for sid, title, attack, counts, why in SCENARIOS:
        count = counts[group][window]
        fired = count >= threshold
        state = ("true_positive" if fired else "false_negative") if attack else ("false_positive" if fired else "true_negative")
        results.append({"id": sid, "title": title, "attack": attack, "count": count, "fired": fired,
                        "state": state, "ok": fired == attack, "why": why})

    caught = sum(r["state"] == "true_positive" for r in results)
    noise = sum(r["state"] == "false_positive" for r in results)
    attacks = sum(r["attack"] for r in results)
    unit = "source IP" if group == "ip" else "account"
    rule = f"Alert when one {unit} has {threshold} or more failed logins within {window} minute{'s' if window > 1 else ''}"
    if caught == attacks and noise == 0:
        message = "All three attacks caught and no false alarms. This rule is ready for the SIEM."
    elif noise and caught == attacks:
        message = f"Every attack is caught, but {noise} false alarm{'s' if noise > 1 else ''}. Analysts stop trusting noisy rules."
    else:
        message = f"{caught} of {attacks} attacks caught, {noise} false alarm{'s' if noise != 1 else ''}. Read the missed rows."
    return {"rule": rule, "results": results, "caught": caught, "attacks": attacks, "false_alarms": noise,
            "message": message, "achieved": ["rule_tuned"] if caught == attacks and noise == 0 else []}
