"""
User accounts and player profiles.

`users`         -> who you are and how you log in (security data).
`user_profiles` -> your game state (level, XP, coins, streak, avatar).

They are separate tables so that login code never needs to touch game data,
and game code never needs to touch password hashes.
"""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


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
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    profile: Mapped["UserProfile"] = relationship(
        back_populates="user", uselist=False, cascade="all, delete-orphan"
    )

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    def __repr__(self) -> str:  # shown when you print a User while debugging
        return f"<User id={self.id} username={self.username!r} role={self.role}>"


class UserProfile(Base):
    __tablename__ = "user_profiles"

    # The profile's primary key IS the user id: exactly one profile per user.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    display_name: Mapped[str] = mapped_column(String(40))
    avatar_key: Mapped[str] = mapped_column(String(40), default="operator-01")
    # Cached totals. From Phase 2 the XP ledger is the source of truth and updates these.
    total_xp: Mapped[int] = mapped_column(Integer, default=0)
    coins: Mapped[int] = mapped_column(Integer, default=0)
    level: Mapped[int] = mapped_column(Integer, default=1)
    current_streak: Mapped[int] = mapped_column(Integer, default=0)
    longest_streak: Mapped[int] = mapped_column(Integer, default=0)
    timezone: Mapped[str] = mapped_column(String(64), default="Asia/Kolkata")
    onboarding_done: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User] = relationship(back_populates="profile")
