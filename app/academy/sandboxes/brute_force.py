"""
Brute-force sandbox: a SIMULATED dictionary attack against a fake login.

Nothing is sent anywhere. The server walks through a list of the most common passwords
and compares each one with a fake account's password, exactly like an attacker's tool
would, and returns the timeline so the learner can watch it happen.

Safe mode turns on the same defence CyberGuard itself uses (security/rate_limit.py):
after 5 failed attempts the account is locked, so the attack stops long before it
reaches the right password.
"""

COMMON_PASSWORDS = [
    "123456", "password", "123456789", "qwerty", "12345678", "111111", "abc123",
    "password1", "iloveyou", "admin", "welcome", "monkey", "dragon", "letmein",
    "football", "india123", "princess", "sunshine", "qwerty123", "master",
    "shadow", "freedom", "superman", "batman", "trustno1", "hello123",
    "starwars", "computer", "cricket", "pass@123",
]
FAKE_ACCOUNTS = {
    "neha": {"password": "sunshine", "note": "weak: a common word"},
    "admin": {"password": "S3cure!Admin#2026", "note": "strong: long and random"},
}
LOCKOUT_AFTER = 5
SECONDS_PER_GUESS = 0.4  # simulated network delay per attempt


def run(inputs: dict, mode: str, **_ctx) -> dict:
    target = str(inputs.get("target", "neha"))
    if target not in FAKE_ACCOUNTS:
        target = "neha"
    protected = mode == "safe"
    real_password = FAKE_ACCOUNTS[target]["password"]

    attempts = []
    cracked = False
    locked = False
    for number, guess in enumerate(COMMON_PASSWORDS, start=1):
        if protected and number > LOCKOUT_AFTER:
            locked = True
            attempts.append({"n": number, "guess": guess, "result": "blocked",
                             "t": round(number * SECONDS_PER_GUESS, 1)})
            break
        success = guess == real_password
        attempts.append({"n": number, "guess": guess, "result": "success" if success else "failed",
                         "t": round(number * SECONDS_PER_GUESS, 1)})
        if success:
            cracked = True
            break

    achieved = []
    if cracked and target == "neha" and not protected:
        achieved.append("cracked_weak")
    if protected and locked and not cracked:
        achieved.append("attack_stopped")

    if cracked:
        message = f"Cracked! '{target}' used '{real_password}', number {len(attempts)} on the attacker's list."
    elif locked:
        message = f"Account locked after {LOCKOUT_AFTER} failed attempts. The attack stopped."
    else:
        message = f"All {len(COMMON_PASSWORDS)} common passwords failed. A strong password beat the list."

    return {
        "target": target,
        "account_note": FAKE_ACCOUNTS[target]["note"],
        "attempts": attempts,
        "cracked": cracked,
        "locked": locked,
        "protected": protected,
        "message": message,
        "achieved": achieved,
    }
