"""
SQL Injection sandbox: a fake login form backed by a throwaway database.

Every run creates a brand-new SQLite database IN MEMORY (it never touches a file),
fills it with 3 fake users, runs ONE query built from the learner's input, and throws
the database away. The learner sees the exact query that was built, so they can see
how their input changed its meaning.

Safety layers (defence in depth - a good viva topic):
1. In-memory database with fake data only, recreated on every run.
2. sqlite3's execute() refuses to run more than one statement ("'; DROP TABLE ..." fails).
3. An AUTHORIZER only allows reading: no INSERT/UPDATE/DELETE/ATTACH/PRAGMA, no extensions.
4. A PROGRESS HANDLER stops any query that runs too long (no freezing the server).
5. Inputs are limited to 120 characters.
"""

import sqlite3

FAKE_USERS = [
    (1, "admin", "S3cure!Admin#2026", "admin"),
    (2, "priya", "sunflower88", "customer"),
    (3, "rahul", "cricket@2024", "customer"),
]
MAX_INPUT = 120
MAX_VM_STEPS = 200  # progress-handler calls (each = 1,000 SQLite instructions)

ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
BLOCKED_FUNCTIONS = {"load_extension", "randomblob", "zeroblob", "sqlite_compileoption_get"}


def _authorizer(action, arg1, arg2, _db, _trigger):
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in BLOCKED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK if action in ALLOWED_ACTIONS else sqlite3.SQLITE_DENY


def _fresh_database() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, role TEXT)")
    conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", FAKE_USERS)
    conn.set_authorizer(_authorizer)  # from now on: read-only

    steps = {"n": 0}

    def stop_if_too_long():
        steps["n"] += 1
        return 1 if steps["n"] > MAX_VM_STEPS else 0  # non-zero aborts the query

    conn.set_progress_handler(stop_if_too_long, 1000)
    return conn


def looks_like_injection(text: str) -> bool:
    lowered = text.lower()
    return any(token in lowered for token in ("'", '"', "--", "/*", " or ", ";"))


def run(inputs: dict, mode: str, **_ctx) -> dict:
    username = str(inputs.get("username", ""))[:MAX_INPUT]
    password = str(inputs.get("password", ""))[:MAX_INPUT]
    safe = mode == "safe"

    conn = _fresh_database()
    try:
        if safe:
            query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
            params = [username, password]
            rows = conn.execute(query, params).fetchall()
        else:
            # DELIBERATELY VULNERABLE: the input is glued straight into the SQL text.
            query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
            params = None
            rows = conn.execute(query).fetchall()
        error = None
    except (sqlite3.Error, sqlite3.Warning) as exc:
        rows, error = [], f"Database error: {exc}"
    finally:
        conn.close()

    real = {u[1]: u[2] for u in FAKE_USERS}
    honest_login = real.get(username) == password
    first = rows[0] if rows else None
    achieved = []
    if first and not honest_login:
        achieved.append("login_bypassed")
        if first[2] == "admin":
            achieved.append("bypass_admin")
    attack_attempted = looks_like_injection(username) or looks_like_injection(password)
    if safe and attack_attempted and not rows:
        achieved.append("blocked_injection")

    if error:
        message = "The query broke. Attackers use errors like this to learn how the query is built."
    elif first:
        message = f"Logged in as {first[1]} (role: {first[2]})."
    else:
        message = "Login failed: no matching user."

    return {
        "query": query,
        "params": params,
        "rows": [{"id": r[0], "username": r[1], "role": r[2]} for r in rows],
        "error": error,
        "logged_in_as": first[1] if first else None,
        "message": message,
        "achieved": achieved,
    }
