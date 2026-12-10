"""
Database backup, restore and archiving (report FR 3.2.3 "archive old data ... backup
capabilities", FR 3.2.8 "database backup/restore", section 3.5.1 retention and recovery).

A backup is one .zip file in data/backups:
    manifest.json           what is inside: when, why, by whom, rows per table, schema version
    tables/<table>.jsonl    every row of that table, one JSON object per line

The same format works for SQLite and MySQL, so a backup made on one can be restored on the
other (as long as both are at the same database version). Backups contain password hashes and
session hashes: keep them as private as the database itself.

Storage tiers from the report, as CyberGuard implements them:
    hot   the live database: recent captured requests, alerts, audit log
    warm  archive files in data/archive: older captured requests and audit entries, moved out of
          the database by the retention settings, still readable as JSON lines
    cold  backup and archive files copied off this computer (a USB drive or cloud folder): that
          step is yours, because CyberGuard cannot reach storage outside this computer
"""

import base64
import io
import json
import logging
import os
import re
import tempfile
import zipfile
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from sqlalchemy.types import TypeDecorator

import app.models  # noqa: F401  (registers every table)
from app.config import BASE_DIR
from app.database import Base
from app.models.gamification import Notification
from app.models.lab import AttackRun, Detection, NetworkData, RunStatus
from app.models.system import AuditLog
from app.models.user import User, utcnow
from app.services import settings_service
from app.services.audit_service import log_action

logger = logging.getLogger("cyberguard.backup")

BACKUP_FORMAT = "cyberguard-backup"
ARCHIVE_FORMAT = "cyberguard-archive"
FILE_NAME = re.compile(r"^cyberguard-(backup|archive)-\d{8}-\d{6}(-[a-z0-9-]{1,30})?\.zip$")
MAX_UPLOAD_BYTES = 200 * 1024 * 1024
MAX_UNPACKED_BYTES = 2 * 1024 * 1024 * 1024
CHUNK = 500


class BackupError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def backup_dir() -> Path:
    path = Path(os.environ.get("CG_BACKUP_DIR") or BASE_DIR / "data" / "backups")
    path.mkdir(parents=True, exist_ok=True)
    return path


def archive_dir() -> Path:
    path = Path(os.environ.get("CG_ARCHIVE_DIR") or BASE_DIR / "data" / "archive")
    path.mkdir(parents=True, exist_ok=True)
    return path


# ----------------------------------------------------------------------------- row <-> JSON
def _to_json(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    raise TypeError(f"Cannot store {type(value).__name__} in a backup")


def _line(row) -> str:
    return json.dumps(dict(row._mapping), default=_to_json, ensure_ascii=False) + "\n"


def _readers(table):
    """For each column, a function turning the JSON value back into the Python value."""
    readers = {}
    for column in table.columns:
        column_type = column.type
        if isinstance(column_type, TypeDecorator):  # e.g. UTCDateTime: look at the type it wraps
            column_type = column_type.impl_instance
        try:
            kind = column_type.python_type
        except NotImplementedError:
            continue
        if kind is datetime:
            readers[column.name] = datetime.fromisoformat
        elif kind is date:
            readers[column.name] = date.fromisoformat
        elif kind is bytes:
            readers[column.name] = base64.b64decode
    return readers


def _schema_revision(connection) -> str | None:
    from alembic.runtime.migration import MigrationContext
    return MigrationContext.configure(connection).get_current_revision()


def _stamp(now: datetime) -> str:
    return now.strftime("%Y%m%d-%H%M%S")


def _new_file(folder: Path, kind: str, reason: str, now: datetime) -> Path:
    """A file name that is not taken yet (two backups in the same second get -2, -3 ...)."""
    path = folder / f"cyberguard-{kind}-{_stamp(now)}-{reason}.zip"
    number = 2
    while path.exists():
        path = folder / f"cyberguard-{kind}-{_stamp(now)}-{reason}-{number}.zip"
        number += 1
    return path


def _safe_path(folder: Path, name: str) -> Path:
    """Only plain CyberGuard file names are accepted, so a name can never point outside the folder."""
    if not FILE_NAME.match(name or ""):
        raise BackupError(404, "No such file.")
    path = folder / name
    if not path.is_file():
        raise BackupError(404, "No such file.")
    return path


# ----------------------------------------------------------------------------- backups
def create_backup(engine: Engine, reason: str = "manual", made_by: str = "system") -> dict:
    """Write every table to a new backup file and return its description."""
    now = utcnow()
    folder = backup_dir()
    counts: dict[str, int] = {}
    handle, temp_name = tempfile.mkstemp(dir=folder, suffix=".partial")
    os.close(handle)
    try:
        with engine.connect() as connection:
            if engine.dialect.name == "mysql":
                # One consistent snapshot of all tables, even while people keep using CyberGuard.
                connection = connection.execution_options(isolation_level="REPEATABLE READ")
            with connection.begin():
                revision = _schema_revision(connection)
                with zipfile.ZipFile(temp_name, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    for table in Base.metadata.sorted_tables:
                        count = 0
                        with archive.open(f"tables/{table.name}.jsonl", "w") as member:
                            result = connection.execution_options(yield_per=1000).execute(select(table))
                            for row in result:
                                member.write(_line(row).encode("utf-8"))
                                count += 1
                        counts[table.name] = count
                    archive.writestr("manifest.json", json.dumps({
                        "format": BACKUP_FORMAT, "format_version": 1, "app": "CyberGuard",
                        "created_at": now.isoformat(), "reason": reason, "made_by": made_by,
                        "database": engine.dialect.name, "schema_revision": revision, "tables": counts,
                    }, indent=2))
        final = _new_file(folder, "backup", reason, now)
        os.replace(temp_name, final)
    except Exception:
        Path(temp_name).unlink(missing_ok=True)
        raise
    logger.info("Backup %s written (%s rows)", final.name, sum(counts.values()))
    return describe(final)


def _manifest(path: Path) -> dict:
    try:
        with zipfile.ZipFile(path) as archive:
            manifest = json.loads(archive.read("manifest.json"))
    except (zipfile.BadZipFile, KeyError, ValueError, OSError) as error:
        raise BackupError(422, "This is not a CyberGuard backup file (no readable manifest).") from error
    if manifest.get("format") not in (BACKUP_FORMAT, ARCHIVE_FORMAT):
        raise BackupError(422, "This is not a CyberGuard backup file.")
    return manifest


def describe(path: Path) -> dict:
    try:
        manifest = _manifest(path)
    except BackupError as error:
        manifest = {"error": error.message}
    tables = manifest.get("tables") or {}
    return {
        "name": path.name, "size_bytes": path.stat().st_size,
        "created_at": manifest.get("created_at"), "reason": manifest.get("reason"),
        "made_by": manifest.get("made_by"), "database": manifest.get("database"),
        "schema_revision": manifest.get("schema_revision"), "rows": sum(tables.values()),
        "tables": tables, "error": manifest.get("error"), "cutoff": manifest.get("cutoff"),
    }


def list_backups() -> list[dict]:
    files = [p for p in backup_dir().glob("cyberguard-backup-*.zip") if FILE_NAME.match(p.name)]
    return sorted((describe(p) for p in files), key=lambda b: (b["created_at"] or "", b["name"]), reverse=True)


def backup_path(name: str) -> Path:
    return _safe_path(backup_dir(), name)


def delete_backup(name: str) -> None:
    backup_path(name).unlink()


def prune_automatic(keep: int) -> list[str]:
    """Delete the oldest automatic backups so that `keep` remain. Hand-made ones are never touched."""
    autos = sorted((p for p in backup_dir().glob("cyberguard-backup-*-auto*.zip") if FILE_NAME.match(p.name)),
                   key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    removed = []
    for path in autos[keep:]:
        path.unlink(missing_ok=True)
        removed.append(path.name)
    return removed


def save_upload(data: bytes) -> dict:
    """Keep an uploaded backup file (e.g. one copied from another computer) after checking it."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise BackupError(413, "That file is larger than 200 MB.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            unpacked = sum(info.file_size for info in archive.infolist())
            manifest = json.loads(archive.read("manifest.json"))
    except (zipfile.BadZipFile, KeyError, ValueError) as error:
        raise BackupError(422, "This is not a CyberGuard backup file.") from error
    if manifest.get("format") != BACKUP_FORMAT:
        raise BackupError(422, "This is not a CyberGuard backup file.")
    if unpacked > MAX_UNPACKED_BYTES:
        raise BackupError(413, "That backup unpacks to more than 2 GB.")
    allowed = {"manifest.json"} | {f"tables/{t.name}.jsonl" for t in Base.metadata.sorted_tables}
    unexpected = [n for n in names if n not in allowed]
    if unexpected:
        raise BackupError(422, f"The file contains something a CyberGuard backup does not: {unexpected[0][:60]}")
    path = _new_file(backup_dir(), "backup", "uploaded", utcnow())
    path.write_bytes(data)
    return describe(path)


def restore_backup(db: Session, name: str, actor: User, ip: str | None, lab_busy: bool) -> dict:
    """Replace every table's contents with the backup's.

    Safety rules: maintenance mode must be on (nobody else changing data meanwhile), no attack
    simulation may be running, the backup must come from the same database version, and a
    fresh backup of the current data is made first so a restore can itself be undone."""
    if not settings_service.get(db, "maintenance_mode"):
        raise BackupError(409, "Turn on maintenance mode first (Settings tab), so nobody changes data during the restore.")
    if lab_busy:
        raise BackupError(409, "An attack simulation is running. Stop it before restoring.")
    path = backup_path(name)
    manifest = _manifest(path)
    if manifest.get("format") != BACKUP_FORMAT:
        raise BackupError(422, "That file is an archive, not a backup.")
    engine = db.get_bind()
    with engine.connect() as connection:
        current_revision = _schema_revision(connection)
    if manifest.get("schema_revision") != current_revision:
        raise BackupError(409, f"This backup was made at database version {manifest.get('schema_revision')}, but this "
                               f"database is at version {current_revision}. Restore it with the CyberGuard version that made it.")
    safety = create_backup(engine, "pre-restore", actor.username)
    db.commit()
    db.close()  # release this request's connection so the restore has the database to itself
    restored: dict[str, int] = {}
    with zipfile.ZipFile(path) as archive, engine.begin() as connection:
        members = set(archive.namelist())
        for table in reversed(Base.metadata.sorted_tables):
            connection.execute(table.delete())
        for table in Base.metadata.sorted_tables:
            member = f"tables/{table.name}.jsonl"
            if member not in members:
                restored[table.name] = 0
                continue
            readers, batch, count = _readers(table), [], 0
            with archive.open(member) as handle:
                for raw in io.TextIOWrapper(handle, encoding="utf-8"):
                    if not raw.strip():
                        continue
                    row = json.loads(raw)
                    for column, reader in readers.items():
                        if row.get(column) is not None:
                            row[column] = reader(row[column])
                    batch.append(row)
                    if len(batch) >= CHUNK:
                        connection.execute(table.insert(), batch)
                        count, batch = count + len(batch), []
            if batch:
                connection.execute(table.insert(), batch)
                count += len(batch)
            restored[table.name] = count
    settings_service.clear_cache()
    # The backup may have been made with maintenance off: keep it on until the administrator checks things.
    db.expire_all()
    settings_service._store(db, "maintenance_mode", True, None)
    still_there = db.get(User, actor.id)
    log_action(db, "admin.backup.restored", actor_id=still_there.id if still_there else None, ip=ip,
               details={"file": name, "safety_backup": safety["name"], "by": actor.username,
                        "rows": sum(restored.values())})
    db.commit()
    settings_service.clear_cache()
    logger.warning("Database restored from %s by %s (safety copy %s)", name, actor.username, safety["name"])
    return {"restored_from": name, "rows": sum(restored.values()), "tables": restored,
            "safety_backup": safety["name"], "logged_out": still_there is None}


# ----------------------------------------------------------------------------- archiving
def archive_old_data(db: Session, made_by: str = "system", now: datetime | None = None) -> dict:
    """Apply the retention settings: move old captured requests (with their detections) and old
    audit entries into an archive file, then delete them; delete old notifications."""
    now = now or utcnow()
    keep_network = int(settings_service.get(db, "keep_network_days"))
    keep_audit = int(settings_service.get(db, "keep_audit_days"))
    keep_notes = int(settings_service.get(db, "keep_notifications_days"))
    network_cutoff = now - timedelta(days=keep_network)
    audit_cutoff = now - timedelta(days=keep_audit)

    # Requests of a simulation that is still running are never moved, however old.
    active_runs = select(AttackRun.id).where(AttackRun.status.in_(RunStatus.ACTIVE))
    old_requests = select(NetworkData.id).where(
        NetworkData.ts < network_cutoff,
        (NetworkData.run_id.is_(None)) | (NetworkData.run_id.not_in(active_runs)))
    request_ids = list(db.scalars(old_requests))
    audit_ids = list(db.scalars(select(AuditLog.id).where(AuditLog.created_at < audit_cutoff)))
    counts = {"network_data": len(request_ids), "detections": 0, "audit_logs": len(audit_ids)}
    file_name = None

    if request_ids or audit_ids:
        engine = db.get_bind()
        tables = Base.metadata.tables
        target = _new_file(archive_dir(), "archive", "retention", now)
        file_name = target.name
        handle, temp_name = tempfile.mkstemp(dir=target.parent, suffix=".partial")
        os.close(handle)
        try:
            with engine.connect() as connection, zipfile.ZipFile(temp_name, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for table_name, column, ids in (("network_data", "id", request_ids),
                                                ("detections", "network_data_id", request_ids),
                                                ("audit_logs", "id", audit_ids)):
                    table = tables[table_name]
                    written = 0
                    with archive.open(f"tables/{table_name}.jsonl", "w") as member:
                        for start in range(0, len(ids), CHUNK):
                            part = ids[start:start + CHUNK]
                            for row in connection.execute(select(table).where(table.c[column].in_(part))):
                                member.write(_line(row).encode("utf-8"))
                                written += 1
                    counts[table_name] = written
                archive.writestr("manifest.json", json.dumps({
                    "format": ARCHIVE_FORMAT, "format_version": 1, "app": "CyberGuard",
                    "created_at": now.isoformat(), "reason": "retention", "made_by": made_by,
                    "database": engine.dialect.name, "tables": counts,
                    "cutoff": {"network_data_before": network_cutoff.isoformat(),
                               "audit_logs_before": audit_cutoff.isoformat()},
                }, indent=2))
            os.replace(temp_name, target)
        except Exception:
            Path(temp_name).unlink(missing_ok=True)
            raise
        # Only after the archive file is safely written are the rows deleted.
        for start in range(0, len(request_ids), CHUNK):
            part = request_ids[start:start + CHUNK]
            db.execute(delete(Detection).where(Detection.network_data_id.in_(part)))
            db.execute(delete(NetworkData).where(NetworkData.id.in_(part)))
        for start in range(0, len(audit_ids), CHUNK):
            db.execute(delete(AuditLog).where(AuditLog.id.in_(audit_ids[start:start + CHUNK])))

    removed_notes = db.execute(delete(Notification).where(
        Notification.created_at < now - timedelta(days=keep_notes))).rowcount or 0
    counts["notifications_deleted"] = removed_notes
    log_action(db, "admin.data.archived", details={**counts, "file": file_name, "by": made_by})
    db.commit()
    logger.info("Retention run: %s", counts)
    return {"file": file_name, **counts}


def list_archives() -> list[dict]:
    files = [p for p in archive_dir().glob("cyberguard-archive-*.zip") if FILE_NAME.match(p.name)]
    return sorted((describe(p) for p in files), key=lambda b: (b["created_at"] or "", b["name"]), reverse=True)


def archive_path(name: str) -> Path:
    return _safe_path(archive_dir(), name)


# ----------------------------------------------------------------------------- daily jobs
def _older_than(value, hours: float, now: datetime) -> bool:
    if not value:
        return True
    try:
        then = datetime.fromisoformat(value)
    except ValueError:
        return True
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return now - then >= timedelta(hours=hours)


def run_daily(session_factory, now: datetime | None = None) -> dict:
    """Called every minute by the background scheduler; does each job at most once a day."""
    now = now or utcnow()
    done = {}
    with session_factory() as db:
        if settings_service.get(db, "daily_backup") and _older_than(settings_service.get(db, "_last_auto_backup"), 24, now):
            info = create_backup(db.get_bind(), "auto", "daily schedule")
            prune_automatic(int(settings_service.get(db, "keep_backups")))
            settings_service.set_internal(db, "_last_auto_backup", now.isoformat())
            done["backup"] = info["name"]
        if settings_service.get(db, "auto_archive") and _older_than(settings_service.get(db, "_last_archive"), 24, now):
            done["archive"] = archive_old_data(db, "daily schedule", now)
            settings_service.set_internal(db, "_last_archive", now.isoformat())
    return done
