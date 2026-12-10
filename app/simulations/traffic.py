"""
The traffic simulator's core: realistic BEHAVIOUR around a request, and realistic BENIGN inputs.

Public payload lists give us real SQL injection and XSS strings, but no public dataset describes
"how fast this IP is sending requests" or "how many IPs hit the site in the last 10 seconds" at
request level. Those numbers come from here. They are synthetic, and CyberGuard says so: the
model's scores on Brute Force and DDoS show how well it learned THIS simulator, not the internet.

To keep the classes from being trivially separable, normal traffic deliberately includes the
awkward cases the blueprint asks for: a customer called O'Brien, a search for "select a size",
someone who mistypes their password three times, and a flash sale with ten times the usual traffic.
Attack behaviour overlaps with normal behaviour too (a slow manual SQL injection, a slow brute
force, a small DDoS). Phase 6 (the Simulation Lab) reuses these generators for the live feed.
"""

import random
import string

CLASSES = ["normal", "sqli", "xss", "brute_force", "ddos"]

FALLBACK_WORDS = ("blue usb hub cable charger laptop stand wireless mouse keyboard monitor desk lamp bag bottle "
                  "notebook pen phone case headphones speaker router adapter battery screen protector shoes "
                  "shirt jacket cotton steel black white red green small large medium gift delivery return").split()
FALLBACK_NAMES = "Priya Ravi Meera Arjun Neha Rahul Anita Vikram Sara Tom Aisha Kiran Leela Omar Zoe Ian".split()

# Benign inputs that LOOK suspicious on purpose (so "a quote" or "a SQL word" alone never decides).
TRICKY_BENIGN = [
    "O'Brien", "D'Souza", "Shaquille O'Neal", "select a size", "Select size: M", "union jack flag",
    "drop-down menu", "update my address", "delete my old card", "where is my order?", "order by price",
    "Fish & Chips", "Tom & Jerry DVD", "100% cotton", "I <3 this shop", "x < y and y > z", "5' 11\"",
    "it's great -- totally worth it", "rock 'n' roll t-shirt", "AT&T charger", "C# programming book",
    "50% off?", "\"quoted\" review", "table lamp", "from Mumbai to Delhi", "null and void (book)",
    "script writing guide", "on sale = yes?", "my e-mail: priya@example.com", "Order #1042",
    "javascript for beginners", "<b>bold</b> idea?", "1=1 is true, says my kid",
]


class Vocabulary:
    def __init__(self, words: list[str] | None = None, names: list[str] | None = None) -> None:
        self.words = [w for w in (words or FALLBACK_WORDS) if 2 < len(w) < 14] or FALLBACK_WORDS
        self.names = [n for n in (names or FALLBACK_NAMES) if n.isalpha() and 2 < len(n) < 14] or FALLBACK_NAMES


def benign_input(rng: random.Random, vocab: Vocabulary) -> str:
    """One thing a real customer might type into a form, search box or URL."""
    kind = rng.random()
    w = lambda: rng.choice(vocab.words)  # noqa: E731
    name = rng.choice(vocab.names).capitalize()
    if kind < 0.12:
        return rng.choice(TRICKY_BENIGN)
    if kind < 0.35:
        return " ".join(w() for _ in range(rng.randint(1, 4)))                       # a search
    if kind < 0.48:
        return f"{name} {rng.choice(vocab.names).capitalize()}"                       # a full name
    if kind < 0.58:
        return f"{name.lower()}.{w()}{rng.randint(1, 99)}@{rng.choice(['gmail.com', 'example.com', 'outlook.in'])}"
    if kind < 0.68:
        return f"{rng.randint(1, 400)}, {w().capitalize()} Road, {rng.choice(['Bengaluru', 'Pune', 'Delhi', 'Chennai'])} {rng.randint(110001, 600099)}"
    if kind < 0.82:                                                                    # a review or comment
        sentence = " ".join(w() for _ in range(rng.randint(5, 16)))
        return sentence.capitalize() + rng.choice([".", "!", "?", "!!", " :)", "...", ", thanks."])
    if kind < 0.90:
        return str(rng.choice([rng.randint(1, 10), rng.randint(1000, 2400), rng.randint(110001, 600099)]))
    if kind < 0.95:
        return f"{w()}-{w()}-{rng.randint(1, 999)}"                                    # a product slug
    return "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(rng.randint(5, 10)))  # coupon


def password_guess(rng: random.Random, vocab: Vocabulary) -> str:
    """What a brute-force tool sends as the password field."""
    base = rng.choice(vocab.words)
    return rng.choice([base, base.capitalize() + str(rng.randint(0, 2026)), base + "@123", "Password" + str(rng.randint(1, 99)),
                       base[::-1], "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(rng.randint(6, 12)))])


def _normal_target(rng: random.Random) -> dict:
    if rng.random() < 0.15:  # flash sale: ten times the usual traffic, from many real customers
        ips = rng.randint(120, 1500)
        avg = round(rng.uniform(0.3, 2.6), 2)
    else:
        ips = rng.randint(3, 120)
        avg = round(rng.uniform(0.2, 1.6), 2)
    return {"rps": round(ips * avg / 10, 2), "distinct_ips": ips, "avg_per_ip": avg}


def _normal_source(rng: random.Random) -> dict:
    roll = rng.random()
    if roll < 0.07:    # someone who mistypes their password a few times
        failed, users, errors = rng.randint(1, 5), 1, rng.uniform(0.3, 0.85)
    elif roll < 0.17:  # broken links, an expired session, a page that moved
        failed, users, errors = 0, rng.choice([0, 1]), rng.uniform(0.1, 0.6)
    else:
        failed, users, errors = (1 if rng.random() < 0.04 else 0), (1 if rng.random() < 0.3 else 0), rng.choice([0.0, 0.0, rng.uniform(0, 0.15)])
    busy = rng.random() < 0.05  # a power user clicking fast, or a browser preloading pages
    return {"rps": round(rng.uniform(0.8, 3.0) if busy else rng.lognormvariate(-1.6, 0.8), 3),
            "failed_logins": failed, "distinct_usernames": users,
            "distinct_endpoints": rng.randint(1, 14), "error_share": round(errors, 3)}


def with_heavy_source(target: dict, rps: float) -> dict:
    """The whole-site numbers once one extra, busy source is added (an attacker, a crawler, a script).

    Found by live testing in the Attack Lab: an attacker's own requests are part of the site's
    traffic, so while one IP sends 10 requests a second, EVERY visitor sees "many requests per IP"
    for the site. Training data without this made ordinary shoppers look like a DDoS."""
    total = target["rps"] * 10 + rps * 10
    ips = target["distinct_ips"] + 1
    return {"rps": round(total / 10, 2), "distinct_ips": ips, "avg_per_ip": round(total / ips, 2)}


def context(label: str, rng: random.Random, manual: bool = False) -> dict:
    """Source and target behaviour for one request of the given class.
    manual=True: an attacker typing by hand, who looks like an ordinary visitor."""
    target = _normal_target(rng)
    if label in ("normal", "xss") or (manual and label == "sqli"):
        # A quarter of the time, someone else on the site is busy (an attacker or a crawler).
        if rng.random() < 0.25:
            target = with_heavy_source(target, rng.uniform(1.0, 60.0))
        return {"source": _normal_source(rng), "target": target}
    if label == "sqli":
        automated = rng.random() < 0.6  # sqlmap-like tool, or a person testing by hand
        source = {"rps": round(rng.uniform(1.0, 9.0) if automated else rng.lognormvariate(-1.4, 0.7), 3),
                  "failed_logins": rng.choice([0, 0, 0, 1]), "distinct_usernames": rng.choice([0, 1]),
                  "distinct_endpoints": rng.randint(1, 5),
                  "error_share": round(rng.uniform(0.15, 0.8) if automated else rng.uniform(0, 0.4), 3)}
        return {"source": source, "target": with_heavy_source(target, source["rps"]) if automated else target}
    if label == "brute_force":
        slow = rng.random() < 0.25  # spread out on purpose, to stay under simple alarms
        spraying = rng.random() < 0.25  # one password, many usernames
        failed = rng.randint(4, 12) if slow else rng.randint(15, 420)
        source = {"rps": round(rng.uniform(0.05, 0.3) if slow else rng.uniform(0.3, 40.0), 3),
                  "failed_logins": failed,
                  "distinct_usernames": min(failed, rng.randint(5, 40)) if spraying else rng.randint(1, 2),
                  "distinct_endpoints": rng.randint(1, 6) if slow else rng.randint(1, 2),
                  "error_share": round(rng.uniform(0.35, 0.9) if slow else rng.uniform(0.75, 1.0), 3)}
        # The attacker's own guesses are part of the site's traffic.
        return {"source": source, "target": target if slow else with_heavy_source(target, source["rps"])}
    if label == "ddos":
        small = rng.random() < 0.25  # a small botnet that overlaps with a busy flash sale
        ips = rng.randint(60, 500) if small else rng.randint(150, 2500)
        avg = round(rng.uniform(1.0, 3.2) if small else rng.uniform(2.0, 25.0), 2)
        return {"source": {"rps": round(avg / 10 * rng.uniform(0.6, 1.4), 3),  # one bot's share of the flood
                           "failed_logins": 0, "distinct_usernames": 0, "distinct_endpoints": rng.randint(1, 3),
                           "error_share": round(rng.uniform(0.0, 0.6), 3)},
                "target": {"rps": round(ips * avg / 10, 2), "distinct_ips": ips, "avg_per_ip": avg}}
    raise ValueError(f"unknown class {label}")


def observation(label: str, rng: random.Random, vocab: Vocabulary, payload: str | None = None,
                manual: bool = False) -> dict:
    """A complete observation. Attack payloads are passed in (from the public lists); other
    payloads are generated: benign text, password guesses, or a plain page request."""
    if payload is None:
        if label == "brute_force":
            payload = password_guess(rng, vocab)
        elif label == "ddos":
            payload = rng.choice(["", "", rng.choice(vocab.words), f"page={rng.randint(1, 50)}", f"s={rng.randint(1, 10**6)}"])
        else:
            payload = benign_input(rng, vocab)
    return {"payload": payload, **context(label, rng, manual=manual)}
