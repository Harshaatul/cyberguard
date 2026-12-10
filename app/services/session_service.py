"""
Login sessions (the report's Session entity, FR 3.2.1 "session management with a 30-minute timeout").

How it works
1. Logging in creates a row in `user_sessions` and puts a random session id (sid) inside the
   signed login token. The database stores only the SHA-256 of the sid.
2. Every request checks that session: it must not be revoked, not past its absolute expiry
   (ACCESS_TOKEN_MINUTES) and not idle for longer than the Admin Panel setting (30 minutes by default).
3. Activity moves `last_seen_at` forward (at most once a minute, to save database writes).
   Background polling (dashboards refreshing themselves) sends the header X-CG-Background: 1
   and does NOT count as activity, so an unattended screen still times out.
4. Logout, a password change, a password reset or an administrator ends sessions by setting
   `revoked_at` and a reason, which also leaves an audit trail.
"""

import hashlib
import secrets
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.user import User, UserSession, utcnow  # noqa: F401 (UserSession used by routers)

TOUCH_EVERY = timedelta(seconds=60)


def idle_minutes(db: Session) -> int:
    """Minutes without activity before a login ends: set on the Admin Panel, 30 by default."""
    from app.services import settings_service  # local import: settings_service imports audit models
    return int(settings_service.get(db, "session_idle_minutes"))


def _hash(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()


def start_session(db: Session, user: User, ip: str | None, user_agent: str | None) -> str:
    """Create a session and return its raw id (goes into the token, never into the database)."""
    settings = get_settings()
    sid = secrets.token_urlsafe(32)
    now = utcnow()
    db.add(UserSession(
        user_id=user.id, key_hash=_hash(sid), created_at=now, last_seen_at=now,
        expires_at=now + timedelta(minutes=settings.access_token_minutes),
        ip=ip, user_agent=(user_agent or "")[:200] or None,
    ))
    db.flush()
    return sid


def find(db: Session, sid: str | None) -> UserSession | None:
    if not sid:
        return None
    return db.scalar(select(UserSession).where(UserSession.key_hash == _hash(sid)))


def check(db: Session, sid: str | None, user_id: int, touch: bool = True) -> UserSession | None:
    """Return the session if it may still be used; end it (and return None) if it has expired."""
    session = find(db, sid)
    if session is None or session.user_id != user_id or session.revoked_at is not None:
        return None
    now = utcnow()
    idle = timedelta(minutes=idle_minutes(db))
    if now >= session.expires_at or now - session.last_seen_at > idle:
        end(db, session, "idle" if now < session.expires_at else "expired")
        db.commit()
        return None
    if touch and now - session.last_seen_at >= TOUCH_EVERY:
        session.last_seen_at = now
        db.commit()
    return session


def end(db: Session, session: UserSession, reason: str) -> None:
    if session.revoked_at is None:
        session.revoked_at = utcnow()
        session.revoke_reason = reason


def end_all(db: Session, user_id: int, reason: str, keep_id: int | None = None) -> int:
    """End every open session of a user (optionally keeping one). Returns how many were ended."""
    query = (update(UserSession)
             .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
             .values(revoked_at=utcnow(), revoke_reason=reason))
    if keep_id is not None:
        query = query.where(UserSession.id != keep_id)
    return db.execute(query).rowcount or 0


def active(db: Session, user_id: int) -> list[UserSession]:
    """Open sessions that are not expired or idle, newest first."""
    now = utcnow()
    idle_since: datetime = now - timedelta(minutes=idle_minutes(db))
    return list(db.scalars(
        select(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None),
               UserSession.expires_at > now, UserSession.last_seen_at >= idle_since)
        .order_by(UserSession.last_seen_at.desc())
    ))


def view(session: UserSession, current_id: int | None = None) -> dict:
    return {
        "id": session.id, "created_at": session.created_at.isoformat(),
        "last_seen_at": session.last_seen_at.isoformat(), "expires_at": session.expires_at.isoformat(),
        "ip": session.ip, "user_agent": session.user_agent, "current": session.id == current_id,
    }
