"""
DDoS sandbox: a SIMULATED flood against a pretend web server. Only arithmetic, no traffic.

The server can answer 1,000 requests per second. Real customers send 200 per second.
Each bot in the botnet sends just 2 requests per second, which looks like a normal visitor,
so blocking one address or limiting each address does almost nothing. What works is
spreading the load over a big network that filters attack traffic (a DDoS protection service).
"""

CAPACITY = 1000          # requests per second the server can answer
CUSTOMERS = 200          # requests per second from real customers
BOT_RATE = 2             # requests per second from each bot
BOTNETS = (50, 500, 5000)
SECONDS = 30
DEFENCES = {
    "block_ip": "Block the busiest IP address",
    "rate_limit": "Limit each IP to 20 requests per second",
    "ddos_service": "DDoS protection service (CDN with traffic scrubbing)",
}
DEFENCE_NOTES = {
    "block_ip": "Blocking one address removed 2 requests per second out of thousands. A botnet has thousands of addresses.",
    "rate_limit": "Each bot only sends 2 requests per second, far under the limit of 20, so every bot looks like a normal visitor.",
    "ddos_service": "The protection network absorbed the flood across many data centres and filtered 98% of bot traffic before it reached the server.",
}


def _ramp(second: int) -> float:
    """The attack starts at second 5 and reaches full strength at second 10."""
    if second < 5:
        return 0.0
    return min(1.0, (second - 4) / 6)


def run(inputs: dict, mode: str, **_ctx) -> dict:
    try:
        bots = int(inputs.get("bots", 500))
    except (TypeError, ValueError):
        bots = 500
    bots = bots if bots in BOTNETS else 500
    chosen = inputs.get("defences", []) if mode == "safe" else []
    defences = [d for d in DEFENCES if isinstance(chosen, list) and d in chosen]

    timeline = []
    for second in range(SECONDS):
        attack = bots * BOT_RATE * _ramp(second)
        if "block_ip" in defences and attack:
            attack = max(0.0, attack - BOT_RATE)
        if "ddos_service" in defences:
            attack *= 0.02
        total = CUSTOMERS + attack
        served = min(1.0, CAPACITY / total)
        timeline.append({"t": second, "attack": round(attack), "total": round(total),
                         "served": round(served * 100)})

    worst = min(point["served"] for point in timeline)
    peak = max(point["total"] for point in timeline)
    if worst >= 95:
        status, message = "up", "The site stayed up. Every real customer was served."
    elif worst >= 50:
        status, message = "slow", f"The site slowed down: only {worst}% of real customers got a page at the worst moment."
    else:
        status, message = "down", f"The site went down: only {worst}% of real customers got a page. Nothing was hacked; it was simply drowned."

    achieved = []
    if mode != "safe" and worst < 50:
        achieved.append("service_down")
    if mode == "safe" and bots == max(BOTNETS) and worst >= 95:
        achieved.append("service_survived")

    return {
        "bots": bots, "capacity": CAPACITY, "customers": CUSTOMERS, "bot_rate": BOT_RATE,
        "attack_rate": bots * BOT_RATE, "peak": peak, "worst_served": worst, "status": status,
        "timeline": timeline, "message": message, "defences": defences,
        "notes": [DEFENCE_NOTES[d] for d in defences],
        "achieved": achieved,
    }
