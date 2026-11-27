"""
Login flaws sandbox: the staff login page of portal.lab, in two versions.

- "vulnerable": the error message says whether the USERNAME exists, and checking a real account takes
  longer (the server hashes the password only when the user exists). Both leaks let an attacker build
  a list of real usernames before guessing any password: "user enumeration".
- "safe": one message for every failure, and the same work for every attempt (a dummy hash when the
  user does not exist), so a real username and a made-up one look identical.

No password ever works here: the lesson is about what a FAILED login reveals. Response times are fixed
numbers per case, so the lesson and its tests are repeatable.
"""

STAFF = {"ravi", "meera", "arjun"}
CANDIDATES = ["admin", "ravi", "anita", "support", "meera", "test"]
MAX_FIELD = 60

VULNERABLE_NO_USER = ("No account found with that username.", 14)
VULNERABLE_BAD_PASSWORD = ("Incorrect password for {user}.", 268)
SAFE_MESSAGE = "Invalid username or password."


def run(inputs: dict, mode: str, **_ctx) -> dict:
    username = str(inputs.get("username", "")).strip().lower()[:MAX_FIELD]
    if not username:
        return {"username": "", "message": "Type a username to try.", "status": 0, "time_ms": 0,
                "exists": None, "achieved": []}
    exists = username in STAFF

    if mode == "safe":
        # Same message, same status and (nearly) the same time whether or not the user exists.
        time_ms = 266 + len(username) % 3
        return {"username": username, "message": SAFE_MESSAGE, "status": 401, "time_ms": time_ms,
                "exists": None,
                "note": ("A real staff username got exactly the same answer as a made-up one. "
                         "An attacker learns nothing.") if exists else
                        "Now try a username you know is real (you found some in the previous stage).",
                "achieved": ["leak_closed"] if exists else []}

    message, time_ms = VULNERABLE_BAD_PASSWORD if exists else VULNERABLE_NO_USER
    return {"username": username, "message": message.format(user=username), "status": 401, "time_ms": time_ms,
            "exists": exists,
            "note": (f"'{username}' is a real account: the message names a wrong PASSWORD, and the answer took "
                     "much longer because the server checked a password hash.") if exists else
                    "The page says the username does not exist, and it answered almost instantly.",
            "achieved": ["user_found"] if exists else []}
