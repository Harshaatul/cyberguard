"""
Admin Panel logic (report FR 3.2.1 "administrator-controlled account creation/deletion, password
reset" and FR 3.2.8 "user management, role management, performance monitoring, system health
checks").

Safety rules that protect the system from its own administrators:
- you cannot demote, deactivate or delete yourself (ask another administrator), and
- CyberGuard always keeps at least one active administrator.
"""

import os
import shutil
import time
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from app.config import BASE_DIR, get_settings
from app.models.alerts import Alert
from app.models.lab import AttackRun, RunStatus
from app.models.user import Role, User, UserProfile, UserSession, utcnow
from app.schemas.auth import EMAIL_PATTERN, USERNAME_PATTERN
from app.security.hashing import hash_password
from app.services import auth_service, session_service, settings_service
from app.services.audit_service import log_action


class AdminError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


# ----------------------------------------------------------------------------- users
def _active_sessions(db: Session, user_ids: list[int]) -> dict[int, int]:
    if not user_ids:
        return {}
    now = utcnow()
    idle_since = now - timedelta(minutes=session_service.idle_minutes(db))
    rows = db.execute(select(UserSession.user_id, func.count()).where(
        UserSession.user_id.in_(user_ids), UserSession.revoked_at.is_(None),
        UserSession.expires_at > now, UserSession.last_seen_at >= idle_since).group_by(UserSession.user_id))
    return dict(rows.all())


def user_view(user: User, sessions: int = 0) -> dict:
    profile = user.profile
    return {
        "id": user.id, "username": user.username, "email": user.email, "role": user.role,
        "is_active": user.is_active, "must_change_password": user.must_change_password,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "level": profile.level if profile else 1, "xp": profile.total_xp if profile else 0,
        "active_sessions": sessions,
    }


def list_users(db: Session, q: str = "", role: str = "", status: str = "", page: int = 1, per_page: int = 25) -> dict:
    query = select(User)
    needle = q.strip().lower()[:254]
    if needle:
        query = query.where(or_(func.lower(User.username).like(f"%{needle}%"), User.email.like(f"%{needle}%")))
    if role in Role.ALL:
        query = query.where(User.role == role)
    if status == "active":
        query = query.where(User.is_active.is_(True))
    elif status == "inactive":
        query = query.where(User.is_active.is_(False))
    elif status == "temporary_password":
        query = query.where(User.must_change_password.is_(True))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    page = max(1, page)
    users = list(db.scalars(query.order_by(User.created_at.desc(), User.id.desc())
                            .offset((page - 1) * per_page).limit(per_page)))
    sessions = _active_sessions(db, [u.id for u in users])
    return {"users": [user_view(u, sessions.get(u.id, 0)) for u in users], "total": total,
            "page": page, "pages": max(1, -(-total // per_page)),
            "counts": {
                "all": db.scalar(select(func.count()).select_from(User)) or 0,
                "admins": _active_admins(db),
                "inactive": db.scalar(select(func.count()).select_from(User).where(User.is_active.is_(False))) or 0,
            }}


def _active_admins(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(User).where(
        User.role == Role.ADMIN, User.is_active.is_(True))) or 0


def _get(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise AdminError(404, "No such user.")
    return user


def create_user(db: Session, actor: User, username: str, email: str, role: str, ip: str | None) -> tuple[User, str]:
    """Create an account with a temporary password, which the user must change at first login."""
    username, email = username.strip(), email.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise AdminError(422, "Username must be 3-20 characters: letters, numbers or underscore.")
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        raise AdminError(422, "Enter a valid email address.")
    if role not in Role.ALL:
        raise AdminError(422, "Choose a role: trainee or admin.")
    taken = db.scalar(select(User).where(or_(func.lower(User.username) == username.lower(), User.email == email)))
    if taken is not None:
        field = "username" if taken.username.lower() == username.lower() else "email"
        raise AdminError(409, f"That {field} is already registered.")
    password = auth_service.temporary_password()
    user = User(username=username, email=email, password_hash=hash_password(password), role=role,
                must_change_password=True)
    user.profile = UserProfile(display_name=username)
    db.add(user)
    db.flush()
    log_action(db, "admin.user.created", actor_id=actor.id, ip=ip, target_type="user", target_id=user.id,
               details={"username": username, "role": role})
    db.commit()
    return user, password


def update_user(db: Session, actor: User, user_id: int, ip: str | None,
                role: str | None = None, is_active: bool | None = None) -> User:
    user = _get(db, user_id)
    changes = {}
    if role is not None and role != user.role:
        if role not in Role.ALL:
            raise AdminError(422, "Choose a role: trainee or admin.")
        if user.id == actor.id:
            raise AdminError(409, "You cannot change your own role. Ask another administrator.")
        if user.role == Role.ADMIN and user.is_active and _active_admins(db) <= 1:
            raise AdminError(409, "CyberGuard needs at least one active administrator.")
        changes["role"] = {"from": user.role, "to": role}
        user.role = role
    if is_active is not None and is_active != user.is_active:
        if user.id == actor.id:
            raise AdminError(409, "You cannot deactivate your own account.")
        if not is_active and user.role == Role.ADMIN and _active_admins(db) <= 1:
            raise AdminError(409, "CyberGuard needs at least one active administrator.")
        changes["is_active"] = {"from": user.is_active, "to": is_active}
        user.is_active = is_active
        if not is_active:
            user.token_version += 1  # every login token of this user stops working now
            session_service.end_all(db, user.id, "deactivated")
    if changes:
        log_action(db, "admin.user.updated", actor_id=actor.id, ip=ip, target_type="user", target_id=user.id,
                   details={"username": user.username, **changes})
        if "role" in changes:
            # A new role takes effect at the next login; end sessions so it applies right away.
            session_service.end_all(db, user.id, "role_changed")
    db.commit()
    return user


def reset_password(db: Session, actor: User, user_id: int, ip: str | None) -> tuple[User, str]:
    user = _get(db, user_id)
    if user.id == actor.id:
        raise AdminError(409, "Use Account & Security to change your own password.")
    return user, auth_service.reset_password(db, user, actor, ip)


def end_sessions(db: Session, actor: User, user_id: int, ip: str | None) -> int:
    user = _get(db, user_id)
    if user.id == actor.id:
        raise AdminError(409, "Use Account & Security to end your own other sessions.")
    count = session_service.end_all(db, user.id, "ended_by_admin")
    log_action(db, "admin.user.sessions_ended", actor_id=actor.id, ip=ip, target_type="user",
               target_id=user.id, details={"username": user.username, "sessions": count})
    db.commit()
    return count


def delete_user(db: Session, actor: User, user_id: int, confirm: str, ip: str | None) -> None:
    """Delete an account and everything personal to it (progress, XP, reports). Simulations and
    alerts it created stay, without an owner, so the security history remains complete."""
    user = _get(db, user_id)
    if user.id == actor.id:
        raise AdminError(409, "You cannot delete your own account.")
    if confirm.strip() != user.username:
        raise AdminError(422, f"Type the username ({user.username}) to confirm.")
    if user.role == Role.ADMIN and user.is_active and _active_admins(db) <= 1:
        raise AdminError(409, "CyberGuard needs at least one active administrator.")
    if db.scalar(select(func.count()).select_from(AttackRun).where(
            AttackRun.user_id == user.id, AttackRun.status.in_(RunStatus.ACTIVE))):
        raise AdminError(409, "This user has an attack simulation running. Stop it first.")
    details = {"username": user.username, "email": user.email, "role": user.role}
    db.delete(user)
    db.flush()
    log_action(db, "admin.user.deleted", actor_id=actor.id, ip=ip, target_type="user", target_id=user_id, details=details)
    db.commit()


# ----------------------------------------------------------------------------- health
def _check(name: str, status: str, detail: str, **extra) -> dict:
    return {"name": name, "status": status, "detail": detail, **extra}


def _schema_versions(db: Session) -> tuple[str | None, str | None]:
    from alembic.config import Config
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory
    current = MigrationContext.configure(db.connection()).get_current_revision()
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BASE_DIR / "migrations"))
    return current, ScriptDirectory.from_config(config).get_current_head()


def _database_size(db: Session) -> int | None:
    bind = db.get_bind()
    try:
        if bind.dialect.name == "sqlite":
            path = bind.url.database
            if not path or path == ":memory:":
                return None
            return sum(Path(p).stat().st_size for p in (path, path + "-wal") if Path(p).exists())
        return int(db.scalar(text("SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables "
                                  "WHERE table_schema = DATABASE()")) or 0)
    except Exception:  # noqa: BLE001 - size is nice to have, not essential
        return None


def health(db: Session) -> dict:
    """Each check says ok, warn (works, but look at it) or fail (something is broken)."""
    from app.logging_setup import LOG_FILE
    from app.services import backup_service, ml_service
    from app.services.lab_service import lab
    from app.services.report_service import Scheduler

    checks = []
    started = time.perf_counter()
    db.execute(text("SELECT 1"))
    latency = round((time.perf_counter() - started) * 1000, 1)
    dialect = db.get_bind().dialect.name
    version = db.scalar(text("SELECT sqlite_version()" if dialect == "sqlite" else "SELECT VERSION()"))
    checks.append(_check("Database", "ok" if latency < 200 else "warn",
                         f"{'SQLite' if dialect == 'sqlite' else 'MySQL'} {version}, answered in {latency} ms",
                         latency_ms=latency))

    try:
        current, head = _schema_versions(db)
        if current == head:
            checks.append(_check("Database version", "ok", f"Up to date (migration {head})"))
        else:
            checks.append(_check("Database version", "warn" if current is None else "fail",
                                 f"Database is at {current or 'no recorded version'}, code expects {head}. "
                                 "Run: alembic upgrade head"))
    except Exception as error:  # noqa: BLE001
        checks.append(_check("Database version", "warn", f"Could not read: {error.__class__.__name__}"))

    usage = shutil.disk_usage(BASE_DIR)
    free_gb = usage.free / 1024 ** 3
    checks.append(_check("Disk space", "ok" if free_gb >= 1 else "warn" if free_gb >= 0.2 else "fail",
                         f"{free_gb:.1f} GB free of {usage.total / 1024 ** 3:.0f} GB", free_bytes=usage.free))

    # Only check the model's files: loading TensorFlow just for a health check would take seconds.
    model = ml_service.active_version(db)
    if model is None:
        checks.append(_check("AI model", "fail", "No active model. Run train-model.bat."))
    elif not (BASE_DIR / model.file_path).exists():
        checks.append(_check("AI model", "fail", f"Model v{model.version} files are missing. Run train-model.bat again."))
    else:
        checks.append(_check("AI model", "ok", f"Model v{model.version} ready ({model.file_path})"))

    if lab.server_error:
        checks.append(_check("Practice site", "fail", lab.server_error))
    elif lab.server is not None and lab.server.started:
        checks.append(_check("Practice site", "ok", f"Running on 127.0.0.1:{lab.port}"))
    else:
        checks.append(_check("Practice site", "ok", "Starts when someone opens the Attack Simulation Lab"))

    if os.environ.get("CG_DISABLE_SCHEDULER"):
        checks.append(_check("Background jobs", "warn", "Switched off (CG_DISABLE_SCHEDULER is set)"))
    elif Scheduler.last_tick is None:
        checks.append(_check("Background jobs", "warn", "Not started yet"))
    else:
        age = time.time() - Scheduler.last_tick
        checks.append(_check("Background jobs", "ok" if age < 180 else "fail",
                             f"Last ran {int(age)} s ago (reports, daily backup, archiving)"))

    backups = backup_service.list_backups()
    if not backups:
        checks.append(_check("Backups", "warn", "No backup yet. Make one on the Backups tab."))
    else:
        newest = backups[0]
        from datetime import datetime
        age_h = (utcnow() - datetime.fromisoformat(newest["created_at"])).total_seconds() / 3600 if newest["created_at"] else 999
        status = "ok" if age_h <= 26 or not settings_service.get(db, "daily_backup") else "warn"
        checks.append(_check("Backups", status, f"Newest backup is {age_h:.0f} hours old ({len(backups)} kept)"))

    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8"):
            pass
        checks.append(_check("Log file", "ok", f"Writing to data/logs/{LOG_FILE.name}"))
    except OSError as error:
        checks.append(_check("Log file", "fail", f"Cannot write the log file: {error.strerror}"))

    if settings_service.get(db, "maintenance_mode"):
        checks.append(_check("Maintenance mode", "warn", "On: only administrators can use CyberGuard"))
    else:
        checks.append(_check("Maintenance mode", "ok", "Off: everyone can use CyberGuard"))

    worst = "fail" if any(c["status"] == "fail" for c in checks) else "warn" if any(c["status"] == "warn" for c in checks) else "ok"
    return {"status": worst, "checks": checks, "checked_at": utcnow().isoformat()}


def performance(db: Session) -> dict:
    from app.services import metrics
    process = system = None
    try:
        import psutil
        me = psutil.Process()
        with me.oneshot():
            process = {"memory_mb": round(me.memory_info().rss / 1024 ** 2, 1), "threads": me.num_threads(),
                       "cpu_percent": me.cpu_percent(interval=0.1)}
        memory = psutil.virtual_memory()
        system = {"cpu_percent": psutil.cpu_percent(interval=0.1), "memory_percent": memory.percent,
                  "memory_total_gb": round(memory.total / 1024 ** 3, 1), "cpus": psutil.cpu_count()}
    except ImportError:
        pass
    return {"requests": metrics.summary(), "process": process, "system": system,
            "database_bytes": _database_size(db)}


def overview(db: Session) -> dict:
    now = utcnow()
    idle_since = now - timedelta(minutes=session_service.idle_minutes(db))
    return {
        "health": health(db),
        "performance": performance(db),
        "counts": {
            "users": db.scalar(select(func.count()).select_from(User)) or 0,
            "admins": _active_admins(db),
            "online": db.scalar(select(func.count(func.distinct(UserSession.user_id))).where(
                UserSession.revoked_at.is_(None), UserSession.expires_at > now,
                UserSession.last_seen_at >= idle_since)) or 0,
            "open_alerts": db.scalar(select(func.count()).select_from(Alert).where(Alert.status != "resolved")) or 0,
            "simulations": db.scalar(select(func.count()).select_from(AttackRun)) or 0,
        },
        "environment": get_settings().environment,
    }
