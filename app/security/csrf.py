"""
CSRF protection (Cross-Site Request Forgery).

The attack: you are logged in to CyberGuard. You visit an evil site, which secretly submits
a form to CyberGuard. Your browser attaches your login cookie automatically, so the request
looks like it came from you.

The defence used here is the "double-submit cookie":
1. The server puts a random token in a normal (JavaScript-readable) cookie: cg_csrf.
2. Our own JavaScript reads it and copies it into a header, X-CSRF-Token, on every POST.
3. The server checks that header == cookie.

An evil site cannot read our cookies (browsers block that), so it cannot set the header.
The SameSite=Lax cookie setting gives a second layer of protection.
"""

import hmac
import secrets

from fastapi import HTTPException, Request, status

from app.config import get_settings

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf(request: Request) -> None:
    """FastAPI dependency: reject state-changing requests without a matching CSRF token."""
    if request.method in SAFE_METHODS:
        return
    settings = get_settings()
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    header_token = request.headers.get(settings.csrf_header_name, "")
    # compare_digest takes the same time whether the strings match early or late.
    if not cookie_token or not hmac.compare_digest(cookie_token, header_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Security check failed. Refresh the page and try again.",
        )
