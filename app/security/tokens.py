"""
Login tokens (JWT = JSON Web Token).

After you log in, the server gives your browser a signed token inside an httpOnly cookie.
On every request the server checks the signature, so nobody can forge or edit a token
without knowing SECRET_KEY.

A token's payload (readable by anyone, but tamper-proof):
    sub  - the user id
    role - trainee or admin
    tv   - token version (changes when the password changes, which kills old tokens)
    sid  - the session id (see services/session_service.py: 30-minute inactivity timeout)
    iat  - issued at (time)
    exp  - expires at (time)
    jti  - a random unique id for this token
"""

import secrets
from datetime import datetime, timedelta, timezone

import jwt

from app.config import get_settings
from app.models.user import User


def create_access_token(user: User, sid: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "tv": user.token_version,
        "sid": sid,
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict | None:
    """Return the payload if the token is valid and not expired, otherwise None."""
    settings = get_settings()
    try:
        # Passing an explicit algorithms list stops the classic "alg: none" attack.
        return jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "tv", "sid"]},
        )
    except jwt.PyJWTError:
        return None
