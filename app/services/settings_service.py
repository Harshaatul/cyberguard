"""
Settings an administrator can change while CyberGuard runs (report FR 3.2.8 "configuration").

Each setting is defined once below with its type, default and limits. Values are kept in the
`system_settings` table; a setting nobody has changed simply uses its default.

What stays in the .env file instead: secrets (SECRET_KEY, database password), and anything that
only takes effect after a restart (database address, ports). The Admin Panel shows those
read-only so an administrator still sees the whole configuration in one place.

Reading a setting is very common (maintenance mode is checked on every request), so values are
remembered in memory and the memory is refreshed whenever an administrator saves a change.
"""

import threading
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.system import SystemSetting
from app.models.user import User, utcnow
from app.services.audit_service import log_action


@dataclass(frozen=True)
class Definition:
    key: str
    label: str
    group: str
    kind: str  # "bool", "int", "text" or "choice"
    default: object
    help: str
    minimum: int | None = None
    maximum: int | None = None
    max_length: int | None = None
    choices: tuple[str, ...] = field(default_factory=tuple)


def _definitions() -> tuple[Definition, ...]:
    env = get_settings()
    return (
        Definition("maintenance_mode", "Maintenance mode", "Access", "bool", False,
                   "While on, only administrators can use CyberGuard. Everyone else sees the message below."),
        Definition("maintenance_message", "Maintenance message", "Access", "text",
                   "CyberGuard is being updated. Please come back in a little while.",
                   "Shown to users while maintenance mode is on.", max_length=200),
        Definition("allow_registration", "Allow new accounts", "Access", "bool", True,
                   "When off, only an administrator can create accounts (Users tab)."),
        Definition("session_idle_minutes", "Log out after inactivity (minutes)", "Access", "int",
                   env.session_idle_minutes, "The report asks for 30 minutes.", minimum=5, maximum=240),
        Definition("alert_group_minutes", "Group repeated alerts within (minutes)", "Alerts", "int", 2,
                   "The same attack from the same source within this time updates one alert instead of creating new ones.",
                   minimum=1, maximum=60),
        Definition("keep_network_days", "Keep captured requests (days)", "Data retention", "int", 30,
                   "Older captured requests and their detections are moved to an archive file, then removed from the database.",
                   minimum=1, maximum=3650),
        Definition("keep_audit_days", "Keep audit log (days)", "Data retention", "int", 365,
                   "Older audit entries are archived, then removed.", minimum=30, maximum=3650),
        Definition("keep_notifications_days", "Keep notifications (days)", "Data retention", "int", 90,
                   "Older notifications are removed (they are not archived).", minimum=7, maximum=3650),
        Definition("auto_archive", "Archive old data every day", "Data retention", "bool", True,
                   "Applies the three retention periods above once a day."),
        Definition("daily_backup", "Back up the database every day", "Backups", "bool", True,
                   "The report asks for daily backups. Backups are made while CyberGuard is running."),
        Definition("keep_backups", "Automatic backups to keep", "Backups", "int", 7,
                   "Older automatic backups are deleted. Backups you make by hand are never deleted automatically.",
                   minimum=1, maximum=60),
        Definition("log_level", "Application log detail", "Logging", "choice", "INFO",
                   "DEBUG records the most, ERROR the least.", choices=("DEBUG", "INFO", "WARNING", "ERROR")),
    )


class SettingsError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


_lock = threading.Lock()
_cache: dict[str, object] | None = None


def definitions() -> dict[str, Definition]:
    return {d.key: d for d in _definitions()}


def clear_cache() -> None:
    """Forget remembered values (tests call this; a new database means new values)."""
    global _cache
    with _lock:
        _cache = None


def _load(db: Session) -> dict[str, object]:
    global _cache
    with _lock:
        if _cache is None:
            try:
                stored = {row.key: row.value_json for row in db.scalars(select(SystemSetting))}
            except SQLAlchemyError:
                # The table does not exist yet (alembic upgrade head not run): use the defaults.
                db.rollback()
                return {key: d.default for key, d in definitions().items()}
            _cache = {key: stored.get(key, d.default) for key, d in definitions().items()}
            # Keys that start with "_" are CyberGuard's own bookkeeping (e.g. last backup time).
            _cache.update({k: v for k, v in stored.items() if k.startswith("_")})
        return dict(_cache)


def get(db: Session, key: str):
    values = _load(db)
    if key in values:
        return values[key]
    definition = definitions().get(key)
    return definition.default if definition else None


def all_values(db: Session) -> dict[str, object]:
    return {k: v for k, v in _load(db).items() if not k.startswith("_")}


def clean(key: str, value) -> object:
    """Check one value against its definition and return it in the right type."""
    definition = definitions().get(key)
    if definition is None:
        raise SettingsError(f"Unknown setting: {key}.")
    if definition.kind == "bool":
        if not isinstance(value, bool):
            raise SettingsError(f"{definition.label}: choose on or off.")
        return value
    if definition.kind == "int":
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            raise SettingsError(f"{definition.label}: enter a whole number.")
        try:
            number = int(str(value).strip())
        except ValueError:
            raise SettingsError(f"{definition.label}: enter a whole number.") from None
        if not definition.minimum <= number <= definition.maximum:
            raise SettingsError(f"{definition.label}: choose a number from {definition.minimum} to {definition.maximum}.")
        return number
    if definition.kind == "choice":
        if value not in definition.choices:
            raise SettingsError(f"{definition.label}: choose one of {', '.join(definition.choices)}.")
        return value
    text = str(value).strip()
    if not text:
        raise SettingsError(f"{definition.label} cannot be empty.")
    if len(text) > definition.max_length:
        raise SettingsError(f"{definition.label}: at most {definition.max_length} characters.")
    return text


def _store(db: Session, key: str, value, actor_id: int | None) -> None:
    row = db.get(SystemSetting, key)
    if row is None:
        db.add(SystemSetting(key=key, value_json=value, updated_at=utcnow(), updated_by=actor_id))
    else:
        row.value_json = value
        row.updated_at = utcnow()
        row.updated_by = actor_id


def update(db: Session, changes: dict, actor: User, ip: str | None) -> dict[str, object]:
    """Save several settings at once: all are checked first, so a bad value changes nothing."""
    current = all_values(db)
    cleaned = {key: clean(key, value) for key, value in changes.items()}
    changed = {key: value for key, value in cleaned.items() if current.get(key) != value}
    for key, value in changed.items():
        _store(db, key, value, actor.id)
    if changed:
        log_action(db, "admin.settings.changed", actor_id=actor.id, ip=ip,
                   details={key: {"from": current.get(key), "to": value} for key, value in changed.items()})
    db.commit()
    clear_cache()
    if "log_level" in changed:
        from app.logging_setup import set_level
        set_level(changed["log_level"])
    return all_values(db)


def set_internal(db: Session, key: str, value) -> None:
    """Remember CyberGuard's own bookkeeping values, e.g. when the last automatic backup ran."""
    if not key.startswith("_"):
        raise ValueError("Internal setting keys start with an underscore.")
    _store(db, key, value, None)
    db.commit()
    clear_cache()


def view(db: Session) -> dict:
    """Everything the Settings tab shows: editable settings, then read-only ones from .env."""
    values = all_values(db)
    env = get_settings()
    url = env.database_url
    engine = "MySQL" if url.startswith("mysql") else "SQLite" if url.startswith("sqlite") else url.split(":")[0]
    return {
        "editable": [{
            "key": d.key, "label": d.label, "group": d.group, "kind": d.kind, "value": values[d.key],
            "default": d.default, "help": d.help, "minimum": d.minimum, "maximum": d.maximum,
            "max_length": d.max_length, "choices": list(d.choices),
        } for d in definitions().values()],
        "read_only": [
            {"label": "Environment", "value": env.environment, "where": "ENVIRONMENT in .env"},
            {"label": "Database", "value": engine, "where": "DATABASE_URL in .env (setup-mysql.bat switches to MySQL)"},
            {"label": "Longest login (minutes)", "value": env.access_token_minutes, "where": "ACCESS_TOKEN_MINUTES in .env"},
            {"label": "Secure cookies (HTTPS only)", "value": env.cookie_secure, "where": "COOKIE_SECURE in .env"},
            {"label": "Practice site port", "value": env.lab_target_port, "where": "LAB_TARGET_PORT in .env"},
            {"label": "API documentation at /docs", "value": env.is_development, "where": "on only when ENVIRONMENT=development"},
        ],
    }
