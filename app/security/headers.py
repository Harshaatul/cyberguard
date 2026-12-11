"""
Security headers and the CSRF cookie, added to every response by one middleware.

Security headers are instructions to the browser. CyberGuard sets the same headers
that the Website Security Lab will later teach you to look for:

- Content-Security-Policy: only load scripts, styles, fonts and images from our own server.
  Even if an attacker injected <script>, the browser would refuse to run inline code.
- X-Content-Type-Options: nosniff - do not guess file types (stops some injection tricks).
- X-Frame-Options / frame-ancestors: other sites cannot put CyberGuard inside an iframe
  (stops "clickjacking").
- Referrer-Policy: do not leak full URLs to other sites.
- Permissions-Policy: the app never needs camera, microphone or location.

Static files (JS, CSS) also get "Cache-Control: no-cache". The browser may keep a copy,
but must ask the server "has this changed?" before using it (a tiny 304 reply if not).
Without this, after an update a browser can run old JavaScript against the new server.
"""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.config import get_settings
from app.security.csrf import new_csrf_token

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",  # 'self' also covers our own WebSocket (ws://same-host)
        "frame-src 'self'",
        "frame-ancestors 'self'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
    ]
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)

        # A route may set its own policy (the XSS sandbox preview does); otherwise use ours.
        if "content-security-policy" not in response.headers:
            response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/static/") and "cache-control" not in response.headers:
            response.headers["Cache-Control"] = "no-cache"

        # Make sure every visitor has a CSRF token cookie (see security/csrf.py).
        settings = get_settings()
        if settings.csrf_cookie_name not in request.cookies:
            response.set_cookie(
                settings.csrf_cookie_name,
                new_csrf_token(),
                httponly=False,  # our JavaScript must be able to read this one
                samesite="lax",
                secure=settings.cookie_secure,
                path="/",
            )
        return response
