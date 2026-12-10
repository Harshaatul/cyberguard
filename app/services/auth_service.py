"""
Authentication business logic: register, log in, change password.

The router (routers/api/auth.py) only handles HTTP details such as cookies.
All decisions - is this password right? is this account blocked? - live here.
"""

import secrets

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.user import Role, User, UserProfile, utcnow
from app.schemas.auth import RegisterRequest
from app.security.hashing import hash_password, verify_or_dummy, verify_password
from app.security.rate_limit import (
    login_failures_per_account,
    login_failures_per_ip,
    registrations_per_ip,
)
from app.services.audit_service import log_action


class AuthError(Exception):
    """An expected authentication problem, turned into an HTTP error by the router."""

    def __init__(self, status_code: int, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.retry_after = retry_after


GENERIC_LOGIN_ERROR = "Incorrect username or password."


def register_user(db: Session, data: RegisterRequest, ip: str, role: str = Role.TRAINEE) -> User:
    if registrations_per_ip.is_blocked(ip):
        raise AuthError(429, "Too many accounts created from this network. Try again later.",
                        registrations_per_ip.retry_after(ip))

    # Usernames are unique regardless of upper/lower case: "Bob" and "bob" are the same person.
    taken = db.scalar(
        select(User).where(
            or_(func.lower(User.username) == data.username.lower(), User.email == data.email)
        )
    )
    if taken is not None:
        field = "username" if taken.username.lower() == data.username.lower() else "email"
        raise AuthError(409, f"That {field} is already registered.")

    user = User(
        username=data.username,
        email=data.email,
        password_hash=hash_password(data.password),
        role=role,
    )
    user.profile = UserProfile(display_name=data.username)
    db.add(user)
    db.flush()  # gives the new user an id before we write the audit entry

    log_action(db, "auth.register", actor_id=user.id, ip=ip, target_type="user", target_id=user.id)
    db.commit()
    registrations_per_ip.hit(ip)
    return user


def authenticate(db: Session, login: str, password: str, ip: str) -> User:
    """Return the user if the credentials are right. Raise AuthError otherwise."""
    login_key = login.strip().lower()
    account_key = f"{ip}|{login_key}"

    # 1. Stop brute force before doing any expensive work.
    for limiter, key in ((login_failures_per_account, account_key), (login_failures_per_ip, ip)):
        if limiter.is_blocked(key):
            log_action(db, "auth.login.blocked", ip=ip, details={"login": login_key})
            db.commit()
            raise AuthError(
                429,
                "Too many failed attempts. Please wait before trying again.",
                limiter.retry_after(key),
            )

    # 2. Find the user by username or email.
    user = db.scalar(
        select(User).where(or_(func.lower(User.username) == login_key, User.email == login_key))
    )

    # 3. Check the password (same time cost whether or not the user exists).
    password_ok = verify_or_dummy(password, user.password_hash if user else None)

    if not password_ok or user is None or not user.is_active:
        login_failures_per_account.hit(account_key)
        login_failures_per_ip.hit(ip)
        log_action(
            db, "auth.login.failed", actor_id=user.id if user else None, ip=ip,
            details={"login": login_key},
        )
        db.commit()
        # Same message for "no such user" and "wrong password": never reveal which one.
        raise AuthError(401, GENERIC_LOGIN_ERROR)

    login_failures_per_account.reset(account_key)
    user.last_login_at = utcnow()
    log_action(db, "auth.login.success", actor_id=user.id, ip=ip)
    db.commit()
    return user


def change_password(db: Session, user: User, current_password: str, new_password: str, ip: str) -> User:
    if not verify_password(current_password, user.password_hash):
        log_action(db, "auth.password.change_failed", actor_id=user.id, ip=ip)
        db.commit()
        raise AuthError(400, "Current password is incorrect.")
    if user.username.lower() in new_password.lower():
        raise AuthError(422, "Password must not contain your username.")

    user.password_hash = hash_password(new_password)
    user.token_version += 1  # every older login token stops working now
    user.must_change_password = False
    log_action(db, "auth.password.changed", actor_id=user.id, ip=ip)
    db.commit()
    return user


def temporary_password() -> str:
    """A random one-time password that meets the password rules, e.g. Temp-7f3a9c-c41e2b-58."""
    return f"Temp-{secrets.token_hex(3)}-{secrets.token_hex(3)}-{secrets.randbelow(90) + 10}"


def reset_password(db: Session, target: User, actor: User | None, ip: str | None) -> str:
    """Administrator password reset (report FR 3.2.1). Returns the temporary password, which the
    administrator passes on in person. The user must replace it at the next login, and every
    existing session of that user ends now."""
    from app.services import session_service  # local import: session_service imports models only

    password = temporary_password()
    target.password_hash = hash_password(password)
    target.token_version += 1
    target.must_change_password = True
    session_service.end_all(db, target.id, "password_reset")
    log_action(db, "auth.password.reset", actor_id=actor.id if actor else None, ip=ip,
               target_type="user", target_id=target.id)
    db.commit()
    return password
