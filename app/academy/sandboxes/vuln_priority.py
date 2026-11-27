"""
Vulnerability priority sandbox: a scan found six problems, and the team can fix three this week.
The learner picks which three; the server scores every finding by risk, not by CVSS alone:

    risk = CVSS  x  exposure (internet-facing 1.5, internal 1.0)
                 x  exploitation (attacked or exploited in the wild 2.0, not seen 1.0)
                 x  asset value (critical 1.5, normal 1.0, isolated test machine 0.3)

The lesson: the highest CVSS score is not automatically the highest risk. An isolated test VM with a
9.8 matters less than a 6.5 on the customer database that an attacker is already probing.
(The scores are training values for the lab, not official ratings.)
"""

EXPOSURE = {"internet": 1.5, "internal": 1.0}
EXPLOITED = {True: 2.0, False: 1.0}
ASSET = {"critical": 1.5, "normal": 1.0, "test": 0.3}
PICK = 3

# (id, host, finding, CVSS, exposure, exploited?, asset)
FINDINGS = [
    ("php", "shop.lab", "PHP 7.4.3: end of life, many known flaws with public exploits", 9.8, "internet", True, "critical"),
    ("portal", "portal.lab", "Staff login with no lockout and no MFA, brute-forced last week", 8.1, "internet", True, "critical"),
    ("samba", "test-vm", "Remote code execution in an old Samba version (isolated lab VM, no network)", 9.8, "internal", True, "test"),
    ("mysql", "shop.lab", "MySQL port 3306 reachable from the office network; 10.10.20.66 probed it", 6.5, "internal", True, "critical"),
    ("banner", "blog.lab", "Apache version shown in the Server header", 5.3, "internet", False, "normal"),
    ("printer", "printer-2f", "Office printer still uses its default admin password", 7.2, "internal", False, "normal"),
]


def score(finding) -> float:
    _id, _host, _text, cvss, exposure, exploited, asset = finding
    return round(cvss * EXPOSURE[exposure] * EXPLOITED[exploited] * ASSET[asset], 1)


def public_findings() -> list[dict]:
    return [{"id": fid, "host": host, "text": text, "cvss": cvss, "exposure": exposure,
             "exploited": exploited, "asset": asset}
            for fid, host, text, cvss, exposure, exploited, asset in FINDINGS]


def run(inputs: dict, mode: str, **_ctx) -> dict:
    ids = [f[0] for f in FINDINGS]
    raw = inputs.get("chosen") if isinstance(inputs.get("chosen"), list) else []
    chosen = [c for c in dict.fromkeys(raw) if c in ids]
    ranked = sorted(FINDINGS, key=score, reverse=True)
    top = {f[0] for f in ranked[:PICK]}
    rows = [{"id": f[0], "host": f[1], "text": f[2], "cvss": f[3], "risk": score(f), "rank": rank,
             "chosen": f[0] in chosen, "should": f[0] in top}
            for rank, f in enumerate(ranked, start=1)]

    if len(chosen) != PICK:
        return {"rows": [], "message": f"Pick exactly {PICK} findings to fix this week (you picked {len(chosen)}).",
                "correct": 0, "achieved": []}
    correct = len(top & set(chosen))
    if correct == PICK:
        message = ("Right: the three highest RISKS, not the three highest CVSS scores. The 9.8 on the isolated "
                   "test VM can wait; the exposed, attacked, business-critical systems cannot.")
    else:
        message = f"{correct} of {PICK} are among the highest risks. Compare the risk column with the CVSS column."
    return {"rows": rows, "message": message, "correct": correct,
            "achieved": ["prioritised"] if correct == PICK else []}
