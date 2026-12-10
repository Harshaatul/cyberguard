"""
Admin Panel API (report FR 3.2.1 and FR 3.2.8). Every endpoint here is for administrators only,
and every change is written to the audit log.

| Method | Path                                       | What it does                                   |
|--------|--------------------------------------------|------------------------------------------------|
| GET    | /api/admin/overview                        | Health checks, performance, key numbers        |
| GET    | /api/admin/users                           | Search users (q, role, status, page)           |
| POST   | /api/admin/users                           | Create a user with a temporary password        |
| PATCH  | /api/admin/users/{id}                      | Change role, activate or deactivate            |
| POST   | /api/admin/users/{id}/reset-password       | New temporary password                         |
| POST   | /api/admin/users/{id}/end-sessions         | Log the user out everywhere                    |
| DELETE | /api/admin/users/{id}                      | Delete (body: confirm = the username)          |
| GET    | /api/admin/settings                        | Editable and read-only configuration           |
| PUT    | /api/admin/settings                        | Save settings (all checked before any is saved)|
| GET    | /api/admin/backups                         | Backups, archives and the daily-job status     |
| POST   | /api/admin/backups                         | Make a backup now                              |
| POST   | /api/admin/backups/upload                  | Add a backup file from another computer        |
| GET    | /api/admin/backups/{name}/download         | Download a backup                              |
| POST   | /api/admin/backups/{name}/restore          | Restore (body: confirm = "RESTORE")            |
| DELETE | /api/admin/backups/{name}                  | Delete a backup file                           |
| POST   | /api/admin/archive                         | Apply the retention settings now               |
| GET    | /api/admin/archives/{name}/download        | Download an archive                            |
| GET    | /api/admin/logs/app                        | Application log (level, q, limit)              |
| GET    | /api/admin/logs/app/download               | The application log file                       |
| GET    | /api/admin/logs/audit                      | Audit log (action, user, days, page)           |
| GET    | /api/admin/logs/audit.csv                  | The same, as CSV                               |
| GET    | /api/admin/models                          | Trained AI model versions                      |
| POST   | /api/admin/models/{version}/activate       | Use another model version                      |
"""

import csv
import io
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import client_ip, require_admin
from app.models.system import AuditLog
from app.models.user import User, utcnow
from app.security.csrf import verify_csrf
from app.security.rate_limit import SlidingWindowLimiter
from app.services import admin_service, backup_service, ml_service, settings_service
from app.services.audit_service import log_action

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[Depends(verify_csrf)])
heavy_rate = SlidingWindowLimiter(max_events=6, window_seconds=60)  # backups, restores, archiving


class CreateUser(BaseModel):
    username: str = Field(max_length=40)
    email: str = Field(max_length=254)
    role: str = Field(default="trainee", max_length=20)


class UpdateUser(BaseModel):
    role: str | None = Field(default=None, max_length=20)
    is_active: bool | None = None


class Confirm(BaseModel):
    confirm: str = Field(default="", max_length=40)


class SettingsUpdate(BaseModel):
    values: dict


def _fail(error) -> None:
    raise HTTPException(error.status, error.message)


def _heavy(request: Request, admin: User) -> None:
    key = f"{admin.id}"
    if heavy_rate.is_blocked(key):
        raise HTTPException(429, "Too many backup operations in a minute. Wait a moment.")
    heavy_rate.hit(key)


# ----------------------------------------------------------------------------- overview
@router.get("/overview")
def overview(_admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return admin_service.overview(db)


# ----------------------------------------------------------------------------- users
@router.get("/users")
def users(q: str = Query("", max_length=254), role: str = "", status: str = "", page: int = Query(1, ge=1, le=10000),
          _admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return admin_service.list_users(db, q, role, status, page)


@router.post("/users", status_code=201)
def create_user(data: CreateUser, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        user, password = admin_service.create_user(db, admin, data.username, data.email, data.role, client_ip(request))
    except admin_service.AdminError as error:
        _fail(error)
    return {"user": admin_service.user_view(user), "temporary_password": password}


@router.patch("/users/{user_id}")
def update_user(user_id: int, data: UpdateUser, request: Request, admin: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    try:
        user = admin_service.update_user(db, admin, user_id, client_ip(request), data.role, data.is_active)
    except admin_service.AdminError as error:
        _fail(error)
    return admin_service.user_view(user)


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        user, password = admin_service.reset_password(db, admin, user_id, client_ip(request))
    except admin_service.AdminError as error:
        _fail(error)
    return {"user": admin_service.user_view(user), "temporary_password": password}


@router.post("/users/{user_id}/end-sessions")
def end_sessions(user_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        count = admin_service.end_sessions(db, admin, user_id, client_ip(request))
    except admin_service.AdminError as error:
        _fail(error)
    return {"ended": count}


@router.delete("/users/{user_id}")
def delete_user(user_id: int, data: Confirm, request: Request, admin: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    try:
        admin_service.delete_user(db, admin, user_id, data.confirm, client_ip(request))
    except admin_service.AdminError as error:
        _fail(error)
    return {"deleted": user_id}


# ----------------------------------------------------------------------------- settings
@router.get("/settings")
def get_settings_view(_admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return settings_service.view(db)


@router.put("/settings")
def save_settings(data: SettingsUpdate, request: Request, admin: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    try:
        settings_service.update(db, data.values, admin, client_ip(request))
    except settings_service.SettingsError as error:
        raise HTTPException(422, error.message) from None
    return settings_service.view(db)


# ----------------------------------------------------------------------------- backups and archives
@router.get("/backups")
def backups(_admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "backups": backup_service.list_backups(),
        "archives": backup_service.list_archives(),
        "daily_backup": settings_service.get(db, "daily_backup"),
        "keep_backups": settings_service.get(db, "keep_backups"),
        "auto_archive": settings_service.get(db, "auto_archive"),
        "last_auto_backup": settings_service.get(db, "_last_auto_backup"),
        "last_archive": settings_service.get(db, "_last_archive"),
        "retention": {key: settings_service.get(db, key)
                      for key in ("keep_network_days", "keep_audit_days", "keep_notifications_days")},
        "maintenance_mode": settings_service.get(db, "maintenance_mode"),
        "folder": "data/backups", "archive_folder": "data/archive",
    }


@router.post("/backups", status_code=201)
def make_backup(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _heavy(request, admin)
    info = backup_service.create_backup(db.get_bind(), "manual", admin.username)
    log_action(db, "admin.backup.created", actor_id=admin.id, ip=client_ip(request), details={"file": info["name"]})
    db.commit()
    return info


@router.post("/backups/upload", status_code=201)
async def upload_backup(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _heavy(request, admin)
    declared = int(request.headers.get("content-length") or 0)
    if declared > backup_service.MAX_UPLOAD_BYTES:
        raise HTTPException(413, "That file is larger than 200 MB.")
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > backup_service.MAX_UPLOAD_BYTES:
            raise HTTPException(413, "That file is larger than 200 MB.")
    try:
        info = backup_service.save_upload(bytes(data))
    except backup_service.BackupError as error:
        _fail(error)
    log_action(db, "admin.backup.uploaded", actor_id=admin.id, ip=client_ip(request), details={"file": info["name"]})
    db.commit()
    return info


@router.get("/backups/{name}/download")
def download_backup(name: str, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        path = backup_service.backup_path(name)
    except backup_service.BackupError as error:
        _fail(error)
    log_action(db, "admin.backup.downloaded", actor_id=admin.id, ip=client_ip(request), details={"file": name})
    db.commit()
    return FileResponse(path, media_type="application/zip", filename=name)


@router.post("/backups/{name}/restore")
def restore_backup(name: str, data: Confirm, request: Request, admin: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    if data.confirm != "RESTORE":
        raise HTTPException(422, "Type RESTORE to confirm. Everything in the database will be replaced.")
    _heavy(request, admin)
    from app.services.lab_service import lab
    busy = lab.engine is not None and lab.engine.is_alive()
    try:
        return backup_service.restore_backup(db, name, admin, client_ip(request), busy)
    except backup_service.BackupError as error:
        _fail(error)


@router.delete("/backups/{name}")
def delete_backup(name: str, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        backup_service.delete_backup(name)
    except backup_service.BackupError as error:
        _fail(error)
    log_action(db, "admin.backup.deleted", actor_id=admin.id, ip=client_ip(request), details={"file": name})
    db.commit()
    return {"deleted": name}


@router.post("/archive")
def archive_now(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _heavy(request, admin)
    return backup_service.archive_old_data(db, admin.username)


@router.get("/archives/{name}/download")
def download_archive(name: str, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        path = backup_service.archive_path(name)
    except backup_service.BackupError as error:
        _fail(error)
    log_action(db, "admin.archive.downloaded", actor_id=admin.id, ip=client_ip(request), details={"file": name})
    db.commit()
    return FileResponse(path, media_type="application/zip", filename=name)


# ----------------------------------------------------------------------------- logs
@router.get("/logs/app")
def app_log(level: str = Query("INFO", max_length=10), q: str = Query("", max_length=100),
            limit: int = Query(300, ge=1, le=2000), _admin: User = Depends(require_admin)):
    from app import logging_setup
    return logging_setup.read(limit, level.upper(), q)


@router.get("/logs/app/download")
def app_log_download(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.logging_setup import LOG_FILE
    if not LOG_FILE.exists():
        raise HTTPException(404, "There is no log file yet.")
    log_action(db, "admin.log.downloaded", actor_id=admin.id, ip=client_ip(request))
    db.commit()
    return FileResponse(LOG_FILE, media_type="text/plain; charset=utf-8", filename="cyberguard.log")


def _audit_query(db: Session, action: str, user: str, days: int):
    query = select(AuditLog, User.username).outerjoin(User, User.id == AuditLog.actor_id)
    if action:
        query = query.where(AuditLog.action.like(f"{action.strip()[:64]}%"))
    if user:
        query = query.where(func.lower(User.username) == user.strip().lower()[:20])
    if days:
        query = query.where(AuditLog.created_at >= utcnow() - timedelta(days=days))
    return query


def _audit_row(entry: AuditLog, username: str | None) -> dict:
    return {"id": entry.id, "time": entry.created_at.isoformat(), "action": entry.action,
            "user": username or (entry.details_json or {}).get("by"), "ip": entry.ip,
            "target": f"{entry.target_type} {entry.target_id}" if entry.target_type else None,
            "details": entry.details_json or {}}


@router.get("/logs/audit")
def audit_log(action: str = Query("", max_length=64), user: str = Query("", max_length=20),
              days: int = Query(0, ge=0, le=3650), page: int = Query(1, ge=1, le=10000),
              _admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    query = _audit_query(db, action, user, days)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.execute(query.order_by(AuditLog.id.desc()).offset((page - 1) * 50).limit(50)).all()
    groups = sorted({a.split(".")[0] for a in db.scalars(select(AuditLog.action).distinct())})
    return {"entries": [_audit_row(e, u) for e, u in rows], "total": total, "page": page,
            "pages": max(1, -(-total // 50)), "action_groups": groups}


@router.get("/logs/audit.csv")
def audit_csv(request: Request, action: str = Query("", max_length=64), user: str = Query("", max_length=20),
              days: int = Query(0, ge=0, le=3650), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.execute(_audit_query(db, action, user, days).order_by(AuditLog.id.desc()).limit(50000)).all()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["id", "time_utc", "action", "user", "ip", "target", "details"])
    for entry, username in rows:
        row = _audit_row(entry, username)
        # A cell starting with = + - @ could run as a formula in Excel: prefix it with a quote.
        cells = [row["id"], row["time"], row["action"], row["user"] or "", row["ip"] or "", row["target"] or "",
                 str(row["details"])]
        writer.writerow([f"'{c}" if isinstance(c, str) and c[:1] in "=+-@" else c for c in cells])
    log_action(db, "admin.audit.exported", actor_id=admin.id, ip=client_ip(request), details={"rows": len(rows)})
    db.commit()
    return Response(out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="cyberguard-audit-log.csv"'})


# ----------------------------------------------------------------------------- AI models
@router.get("/models")
def models(_admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    view = ml_service.model_view(db, include_versions=True)
    if not view.get("ready"):
        from app.models.ml import ModelVersion
        view["versions"] = [{"version": v.version, "trained_at": v.trained_at, "is_active": v.is_active,
                             "accuracy": v.metrics_json["metrics"]["accuracy"], "macro_f1": v.metrics_json["metrics"]["macro_f1"],
                             "hard_detection": v.metrics_json["hard"]["attack_detection_rate"]}
                            for v in db.scalars(select(ModelVersion).order_by(ModelVersion.version.desc()))]
    return {"active": view.get("version"), "versions": view.get("versions", [])}


@router.post("/models/{version}/activate")
def activate_model(version: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        model = ml_service.activate(db, version)
    except ml_service.MLError as error:
        raise HTTPException(409, str(error)) from None
    log_action(db, "admin.model.activated", actor_id=admin.id, ip=client_ip(request), details={"version": model.version})
    db.commit()
    return {"active": model.version}
