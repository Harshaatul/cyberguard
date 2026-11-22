"""
Phishing sandbox: the learner inspects a fake email and flags the parts that look wrong.

The email itself is drawn by the browser from the lesson's panel (content file). Which parts
are real red flags, and why, stays HERE on the server, so it is only revealed after reporting.
"""

VERDICTS = {
    "from": (True, "The name says ShopKart Accounts, but the address is accounts@shopkart-billing.example, "
                   "not ShopKart's real domain shop.lab. Display names are free to fake."),
    "subject": (True, "Urgency and a threat ('suspended in 24 hours') push you to act before you think."),
    "greeting": (True, "'Dear valued customer' to an employee: the sender does not even know your name."),
    "link": (True, "The text shows shop.lab/billing, but the link really opens http://shop-lab-billing.example/login. "
                   "Hover over a link to see where it really goes."),
    "attachment": (True, "An invoice you were not expecting, from an unknown sender, is the classic way to deliver "
                         "malware. This 'PDF' is really a Windows program."),
    "to": (False, "Your own work address in the To line is normal."),
    "date": (False, "The date and time look normal. Phishing arrives at any hour."),
    "footer": (False, "A company address in the footer proves nothing either way: anyone can copy it."),
}


def run(inputs: dict, mode: str, **_ctx) -> dict:
    flagged = inputs.get("flags", [])
    flagged = {f for f in flagged if f in VERDICTS} if isinstance(flagged, list) else set()

    items = []
    for key, (is_red_flag, why) in VERDICTS.items():
        if is_red_flag:
            state = "found" if key in flagged else "missed"
        else:
            state = "false_alarm" if key in flagged else "ok"
        items.append({"id": key, "state": state, "why": why})

    found = sum(i["state"] == "found" for i in items)
    total = sum(1 for red, _ in VERDICTS.values() if red)
    false_alarms = sum(i["state"] == "false_alarm" for i in items)
    complete = found == total and not false_alarms

    if complete:
        message = f"Reported. You found all {total} red flags with no false alarms."
    elif found == total:
        message = f"All {total} red flags found, but {false_alarms} normal part(s) flagged too. Look again."
    else:
        message = f"{found} of {total} red flags found. Look closer: some are easy to miss."
    return {"items": items, "found": found, "total": total, "false_alarms": false_alarms,
            "message": message, "achieved": ["all_flags_found"] if complete else []}
