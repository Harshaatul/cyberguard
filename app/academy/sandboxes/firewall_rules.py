"""
Firewall sandbox: the learner writes the firewall policy for shop.lab, then the server tests it
against eight pretend connections. Nothing is blocked or sent for real.

The right answer follows two classic rules:
- least privilege: open only what the service needs, and only to who needs it
- default deny: anything without a rule is blocked
"""

ADMIN_IP = "10.10.20.5"
PORTS = {80: "HTTP (website)", 443: "HTTPS (secure website)", 22: "SSH (remote admin)", 3306: "MySQL (database)"}
ACTIONS = ("anyone", "admins", "block")

# (who, source IP, port, should it get through?, why)
TESTS = [
    ("Customer opens the shop", "198.51.100.23", 443, True, "Customers must reach the secure website."),
    ("Customer types http://shop.lab", "192.0.2.144", 80, True, "Port 80 should stay open to redirect visitors to HTTPS."),
    ("Admin logs in with SSH", ADMIN_IP, 22, True, "The admin workstation needs SSH to manage the server."),
    ("Brute-force attacker tries SSH", "203.0.113.77", 22, False, "SSH should only accept the admin workstation."),
    ("Attacker connects to the database", "10.10.20.66", 3306, False, "The database must never be reachable from the network."),
    ("Analyst connects to the database", ADMIN_IP, 3306, False, "Even trusted machines should not query the database directly; the app does."),
    ("Attacker's backdoor on port 8080", "10.10.20.66", 8080, False, "No rule for 8080, so the default policy must block it."),
    ("Scanner tries Telnet", "198.51.100.200", 23, False, "No rule for 23, so the default policy must block it."),
]


def _decide(rules: dict, default: str, source: str, port: int) -> bool:
    action = rules.get(port)
    if action is None:
        return default == "allow"
    if action == "anyone":
        return True
    if action == "admins":
        return source == ADMIN_IP
    return False


def run(inputs: dict, mode: str, **_ctx) -> dict:
    raw = inputs.get("rules", {}) if isinstance(inputs.get("rules"), dict) else {}
    rules = {}
    for port in PORTS:
        action = raw.get(str(port))
        rules[port] = action if action in ACTIONS else "anyone"
    default = "deny" if inputs.get("default") == "deny" else "allow"

    results = []
    for who, source, port, expected, why in TESTS:
        allowed = _decide(rules, default, source, port)
        results.append({"who": who, "source": source, "port": port, "expected": "allow" if expected else "block",
                        "actual": "allow" if allowed else "block", "ok": allowed == expected, "why": why})
    passed = sum(r["ok"] for r in results)
    if passed == len(results):
        message = "Every test passed: customers get in, the admin gets in, everything else is blocked."
    else:
        message = f"{passed} of {len(results)} tests passed. Read the failed ones and adjust your rules."
    return {"results": results, "passed": passed, "total": len(results), "default": default,
            "message": message, "achieved": ["policy_correct"] if passed == len(results) else []}
