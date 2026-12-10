"""
Reusable FastAPI dependencies.

A dependency is a function FastAPI runs before your endpoint. For example, an endpoint
declared with `user: User = Depends(get_current_user)` only runs if the visitor is logged in,
and receives the logged-in user as an argument. This keeps security checks in ONE place.
"""

from fastapi import Depends, HTTPException, Request, WebSocketException, status
from starlette.requests import HTTPConnection
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.user import User
from app.security.tokens import decode_access_token
from app.services import session_service

# While a temporary password is in place, only these paths work (everything else asks the
# user to choose a new password first).
PASSWORD_CHANGE_PATHS = ("/account", "/api/auth/", "/static/", "/logout")


class PasswordChangeRequired(Exception):
    """Raised for a user with a temporary password; main.py turns it into a redirect or a 403."""


# While maintenance mode is on, these still work for everyone, so an administrator can log in.
MAINTENANCE_OPEN_PATHS = ("/login", "/api/auth/login", "/api/auth/logout", "/logout", "/api/health")


class MaintenanceMode(Exception):
    """Raised for non-administrators while maintenance mode is on; main.py shows the 503 page."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def client_ip(request: Request) -> str:
    """The visitor's IP address (used for rate limiting and audit logs)."""
    return request.client.host if request.client else "unknown"


def user_from_token(db: Session, token: str | None, touch: bool = True) -> tuple[User | None, dict | None]:
    """Check a login token (from the cookie) and its session. Returns (user, payload) or (None, None).

    touch=False checks the session without counting the request as activity."""
    if not token:
        return None, None
    payload = decode_access_token(token)
    if payload is None:
        return None, None
    try:
        user_id = int(payload["sub"])
    except (KeyError, ValueError):
        return None, None
    user = db.get(User, user_id)
    # Reject tokens for deleted/disabled users, or issued before the last password change.
    if user is None or not user.is_active or payload.get("tv") != user.token_version:
        return None, None
    # The session must still be open: not logged out, revoked, or idle for 30 minutes.
    session = session_service.check(db, payload.get("sid"), user.id, touch=touch)
    if session is None:
        return None, None
    payload["session_id"] = session.id
    return user, payload


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    """Return the logged-in user, or None for anonymous visitors."""
    background = request.headers.get("X-CG-Background") == "1"
    user, payload = user_from_token(db, request.cookies.get(get_settings().access_cookie_name),
                                    touch=not background)
    if user is not None:
        request.state.session_id = payload["session_id"]
        if user.must_change_password and not request.url.path.startswith(PASSWORD_CHANGE_PATHS):
            raise PasswordChangeRequired()
    return user


def get_current_user(user: User | None = Depends(get_optional_user)) -> User:
    """Like get_optional_user, but answers 401 Unauthorized when nobody is logged in."""
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Please log in.")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Only administrators get past this. Everyone else receives 403 Forbidden."""
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrators only.")
    return user


def maintenance_gate(connection: HTTPConnection, db: Session = Depends(get_db)) -> None:
    """Runs before every page, API call and WebSocket (report FR 3.2.8 "maintenance mode").

    While an administrator has maintenance mode on, only administrators get through. Static
    files (CSS, JavaScript) are served outside the routers, so the 503 page still looks right."""
    from app.services import settings_service  # local import: avoids an import cycle at startup

    if not settings_service.get(db, "maintenance_mode") or connection.url.path in MAINTENANCE_OPEN_PATHS:
        return
    user, _ = user_from_token(db, connection.cookies.get(get_settings().access_cookie_name), touch=False)
    if user is not None and user.is_admin:
        return
    if connection.scope["type"] == "websocket":
        raise WebSocketException(code=1013, reason="CyberGuard is in maintenance mode.")  # 1013 = try again later
    raise MaintenanceMode(str(settings_service.get(db, "maintenance_message")))
