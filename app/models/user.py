"""
User accounts and player profiles.

`users`         -> who you are and how you log in (security data).
`user_sessions` -> every login (the report's Session entity): when it started, when it was
                   last used, and whether it was ended. A session ends after 30 minutes
                   without activity (SESSION_IDLE_MINUTES), at logout, or when revoked.
`user_profiles` -> your game state (level, XP, coins, streak, avatar).

They are separate tables so that login code never needs to touch game data,
and game code never needs to touch password hashes.
"""

from datetime import datetime, timezone

from sqlalchemy import Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base
from app.models.types import UTCDateTime


def utcnow() -> datetime:
    """Current time in UTC. We always store UTC and convert to local time only for display."""
    return datetime.now(timezone.utc)


class Role:
    """Allowed values for User.role."""

    TRAINEE = "trainee"
    ADMIN = "admin"
    ALL = (TRAINEE, ADMIN)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(20), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    # Only the Argon2 hash is stored - never the password itself.
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=Role.TRAINEE)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Increased on every password change. Old login tokens carry the old number,
    # so they stop working immediately (see security/tokens.py).
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    # Set when an administrator resets the password: the user must choose a new one
    # before they can use anything else.
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    profile: Mapped["UserProfile"] = relationship(
        back_populates="user", uselist=False, cascade="all, delete-orphan"
    )

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    def __repr__(self) -> str:  # shown when you print a User while debugging
        return f"<User id={self.id} username={self.username!r} role={self.role}>"


class UserSession(Base):
    """One login. The browser's token carries a random session id; only its SHA-256 is stored,
    so a copy of the database cannot be used to take over a session."""

    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(200), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # logout, idle, password_changed, password_reset, revoked, account_disabled
    revoke_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)


class UserProfile(Base):
    __tablename__ = "user_profiles"

    # The profile's primary key IS the user id: exactly one profile per user.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    display_name: Mapped[str] = mapped_column(String(40))
    avatar_key: Mapped[str] = mapped_column(String(40), default="sentinel")
    # Cached totals. From Phase 2 the XP ledger is the source of truth and updates these.
    total_xp: Mapped[int] = mapped_column(Integer, default=0)
    coins: Mapped[int] = mapped_column(Integer, default=0)
    level: Mapped[int] = mapped_column(Integer, default=1)
    current_streak: Mapped[int] = mapped_column(Integer, default=0)
    longest_streak: Mapped[int] = mapped_column(Integer, default=0)
    timezone: Mapped[str] = mapped_column(String(64), default="Asia/Kolkata")
    onboarding_done: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)

    user: Mapped[User] = relationship(back_populates="profile")
