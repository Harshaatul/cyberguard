"""
Password lab: estimate how long a password would survive an offline cracking attack.

The estimate is deliberately simple so it can be explained in a viva:
    guesses needed  ~= (size of the character set) ^ (length)
    time            =  guesses / 10 billion guesses per second (one modern GPU, fast hash)
Common passwords and keyboard patterns are cracked "instantly" no matter their length,
because attackers try those first.

Privacy: the password is checked in memory and never stored or logged. The page still
tells learners not to type a real password.
"""

import math
import string

from app.academy.sandboxes.brute_force import COMMON_PASSWORDS

GUESSES_PER_SECOND = 10_000_000_000
PATTERNS = ("qwerty", "asdf", "12345", "abcde", "password", "admin", "letmein")
YEAR = 365 * 24 * 3600


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    for unit, size in (("centuries", 100 * YEAR), ("years", YEAR), ("days", 86400),
                       ("hours", 3600), ("minutes", 60), ("seconds", 1)):
        if seconds >= size:
            value = seconds / size
            if unit == "centuries" and value > 1000:
                return "longer than the age of the universe" if seconds > 4.3e17 else "thousands of centuries"
            return f"{value:,.0f} {unit}"
    return "instantly"


def run(inputs: dict, mode: str, **_ctx) -> dict:
    password = str(inputs.get("password", ""))[:128]
    lowered = password.lower()

    pools = [
        (string.ascii_lowercase, 26, "lowercase"), (string.ascii_uppercase, 26, "uppercase"),
        (string.digits, 10, "digits"), (string.punctuation + " ", 33, "symbols"),
    ]
    charset = sum(size for chars, size, _ in pools if any(c in chars for c in password))
    used = [name for chars, _, name in pools if any(c in chars for c in password)]
    warnings = []
    if lowered in COMMON_PASSWORDS:
        warnings.append("This is on every attacker's list of common passwords.")
    if any(p in lowered for p in PATTERNS):
        warnings.append("Contains a well-known pattern attackers try early.")
    if len(password) < 12:
        warnings.append("Shorter than 12 characters.")

    if not password:
        seconds = 0.0
    elif lowered in COMMON_PASSWORDS or any(p in lowered for p in PATTERNS):
        seconds = 0.0
    else:
        seconds = (charset ** len(password)) / GUESSES_PER_SECOND / 2  # on average, half the space
    bits = round(len(password) * math.log2(charset), 1) if charset else 0.0

    achieved = ["strong_password"] if seconds > 100 * YEAR and not warnings else []
    return {
        "length": len(password),
        "character_sets": used,
        "entropy_bits": bits,
        "crack_time": human_time(seconds),
        "warnings": warnings,
        "message": "Strong enough to outlast an offline attack." if achieved else
                   "An attacker with one graphics card could crack this " + human_time(seconds) + ".",
        "achieved": achieved,
    }
