"""
Cookie flags sandbox: the learner chooses the settings of shop.lab's session cookie, then the server
replays six situations against it. Nothing is sent anywhere: each test is a rule about how browsers
treat cookies.

The right answer is HttpOnly + Secure + SameSite=Lax + a short idle timeout. SameSite=Strict is also
secure, but it logs customers out when they arrive from a link in an email, so the usability test
fails: security settings must still let people use the site.
"""

SAMESITE = ("None", "Lax", "Strict")
LIFETIMES = {"30d": "30 days", "30m": "30 minutes of inactivity"}

# (id, situation, kind, should it work?, why)
TESTS = [
    ("browse", "Customer shops normally over HTTPS", "use", True,
     "The cookie must reach the shop on ordinary visits, or nobody stays logged in."),
    ("email_link", "Customer clicks a link to the shop in an order email", "use", True,
     "Arriving from another site by a normal link should keep the customer logged in."),
    ("xss", "A script injected on the page reads document.cookie and sends it away", "attack", False,
     "HttpOnly hides the cookie from JavaScript, so even an XSS bug cannot read it."),
    ("wifi", "Someone on cafe Wi-Fi watches a plain http:// request to the shop", "attack", False,
     "Secure means the browser only sends the cookie over HTTPS, where it is encrypted."),
    ("csrf", "evil.example secretly submits a form to shop.lab/account/email", "attack", False,
     "SameSite=Lax (or Strict) stops the browser attaching the cookie to another site's form POST."),
    ("library", "The next person on a shared library PC opens the shop two hours later", "attack", False,
     "A short idle timeout ends the session, so the next person finds a logged-out shop."),
]


def _settings(inputs: dict) -> dict:
    samesite = inputs.get("samesite") if inputs.get("samesite") in SAMESITE else "None"
    lifetime = inputs.get("lifetime") if inputs.get("lifetime") in LIFETIMES else "30d"
    return {"httponly": inputs.get("httponly") is True, "secure": inputs.get("secure") is True,
            "samesite": samesite, "lifetime": lifetime}


def _works(test_id: str, s: dict) -> bool:
    """Does the cookie reach (or get used by) whoever is in this situation?"""
    if test_id == "browse":
        return True
    if test_id == "email_link":
        return s["samesite"] != "Strict"  # Strict sends no cookie when you arrive from another site
    if test_id == "xss":
        return not s["httponly"]
    if test_id == "wifi":
        return not s["secure"]
    if test_id == "csrf":
        return s["samesite"] == "None"
    if test_id == "library":
        return s["lifetime"] == "30d"
    return False


def header(s: dict) -> str:
    parts = ["Set-Cookie: PHPSESSID=8f3c2a91d0b4e7f6", "Path=/"]
    if s["lifetime"] == "30d":
        parts.append("Max-Age=2592000")  # 30 days, kept even after the browser closes
    if s["httponly"]:
        parts.append("HttpOnly")
    if s["secure"]:
        parts.append("Secure")
    parts.append(f"SameSite={s['samesite']}")
    return "; ".join(parts)


def run(inputs: dict, mode: str, **_ctx) -> dict:
    s = _settings(inputs)
    results = []
    for test_id, situation, kind, should_work, why in TESTS:
        works = _works(test_id, s)
        ok = works == should_work
        if kind == "use":
            outcome = "Works" if works else "Customer is logged out"
        else:
            outcome = "Attack succeeds" if works else "Blocked"
        results.append({"id": test_id, "situation": situation, "kind": kind, "outcome": outcome, "ok": ok,
                        "why": why})
    passed = sum(r["ok"] for r in results)
    if passed == len(results):
        message = "All six pass: every attack is blocked and customers can still shop."
    elif s["samesite"] == "Strict" and passed == len(results) - 1:
        message = ("Secure, but customers coming from an email link are logged out. "
                   "Lax blocks the attack and keeps normal links working.")
    else:
        message = f"{passed} of {len(results)} pass. Read the failed rows and change the settings."
    note = ("Max-Age keeps the cookie for 30 days, even after the browser is closed." if s["lifetime"] == "30d"
            else "No Max-Age: the browser forgets the cookie when it closes, and the server also ends the "
                 "session after 30 minutes without activity.")
    return {"results": results, "passed": passed, "total": len(results), "header": header(s), "note": note,
            "message": message, "achieved": ["cookie_secure"] if passed == len(results) else []}
