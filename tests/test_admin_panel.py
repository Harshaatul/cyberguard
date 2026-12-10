"""
Admin Panel (report FR 3.2.1 account creation/deletion and password reset, FR 3.2.8 user and
role management, configuration, backup/restore, log management, performance monitoring, health
checks and maintenance mode, FR 3.2.3 / 3.5.1 archiving and retention).
"""

import io
import json
import zipfile
from datetime import timedelta

import pytest
from sqlalchemy import func, select
from starlette.websockets import WebSocketDisconnect

from app.models.gamification import Notification
from app.models.lab import Detection, NetworkData
from app.models.system import AuditLog
from app.models.user import User, utcnow
from app.services import backup_service, settings_service
from tests.conftest import complete_onboarding, csrf_headers, register

ADMIN_PASSWORD = "Str0ng-pass-phrase"


def login(client, name, password=ADMIN_PASSWORD):
    client.cookies.delete("cg_access")
    return client.post("/api/auth/login", json={"login": name, "password": password}, headers=csrf_headers(client))


def make_admin(client, db_session_factory, username="chief", email="chief@example.com"):
    assert register(client, username, email).status_code == 201
    complete_onboarding(client)
    with db_session_factory() as db:
        db.scalar(select(User).where(User.username == username)).role = "admin"
        db.commit()


def admin_client(client, db_session_factory):
    make_admin(client, db_session_factory)
    return client


def test_only_admins_reach_the_admin_panel(client, db_session_factory):
    register(client, "trainee_1", "t1@example.com")
    complete_onboarding(client)
    assert client.get("/admin").status_code == 403
    for path in ("/api/admin/overview", "/api/admin/users", "/api/admin/settings", "/api/admin/backups",
                 "/api/admin/logs/audit", "/api/admin/logs/app", "/api/admin/models"):
        assert client.get(path).status_code == 403, path
    make_admin(client, db_session_factory)
    assert client.get("/admin").status_code == 200
    overview = client.get("/api/admin/overview").json()
    names = {check["name"] for check in overview["health"]["checks"]}
    assert {"Database", "Disk space", "AI model", "Backups", "Log file", "Maintenance mode"} <= names
    assert overview["counts"]["users"] == 2
    # Performance monitoring has timed the requests above.
    assert overview["performance"]["requests"]["requests"] >= 5
    assert overview["performance"]["requests"]["p95_ms"] > 0


def test_admin_creates_a_user_with_a_temporary_password(client, db_session_factory):
    admin_client(client, db_session_factory)
    response = client.post("/api/admin/users", json={"username": "new_cadet", "email": "Cadet@Example.com", "role": "trainee"},
                           headers=csrf_headers(client))
    assert response.status_code == 201
    temporary = response.json()["temporary_password"]
    assert response.json()["user"]["must_change_password"] is True
    assert response.json()["user"]["email"] == "cadet@example.com"
    assert client.post("/api/admin/users", json={"username": "NEW_CADET", "email": "x@example.com"},
                       headers=csrf_headers(client)).status_code == 409
    assert client.post("/api/admin/users", json={"username": "a b", "email": "x@example.com"},
                       headers=csrf_headers(client)).status_code == 422
    # The new user can log in with it, but must choose a new password first.
    assert login(client, "new_cadet", temporary).status_code == 200
    assert client.get("/api/dashboard").status_code == 403
    with db_session_factory() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "admin.user.created")) is not None


def test_role_changes_and_safety_rules(client, db_session_factory):
    admin_client(client, db_session_factory)
    with db_session_factory() as db:
        me = db.scalar(select(User).where(User.username == "chief")).id
    target = client.post("/api/admin/users", json={"username": "deputy", "email": "deputy@example.com"},
                         headers=csrf_headers(client)).json()["user"]["id"]
    # You cannot demote, deactivate or delete yourself.
    assert client.patch(f"/api/admin/users/{me}", json={"role": "trainee"}, headers=csrf_headers(client)).status_code == 409
    assert client.patch(f"/api/admin/users/{me}", json={"is_active": False}, headers=csrf_headers(client)).status_code == 409
    assert client.request("DELETE", f"/api/admin/users/{me}", json={"confirm": "chief"}, headers=csrf_headers(client)).status_code == 409
    # Promote, then demote again.
    response = client.patch(f"/api/admin/users/{target}", json={"role": "admin"}, headers=csrf_headers(client))
    assert response.status_code == 200 and response.json()["role"] == "admin"
    assert client.patch(f"/api/admin/users/{target}", json={"role": "trainee"}, headers=csrf_headers(client)).json()["role"] == "trainee"
    assert client.patch(f"/api/admin/users/{target}", json={"role": "root"}, headers=csrf_headers(client)).status_code == 422
    # Listing and searching.
    listing = client.get("/api/admin/users", params={"q": "depu"}).json()
    assert [u["username"] for u in listing["users"]] == ["deputy"]
    assert client.get("/api/admin/users", params={"status": "temporary_password"}).json()["total"] == 1
    assert client.get("/api/admin/users").json()["counts"]["admins"] == 1


def test_deactivate_reset_and_delete(client, db_session_factory):
    make_admin(client, db_session_factory)
    client.cookies.delete("cg_access")
    register(client, "cadet_9", "c9@example.com")
    login(client, "chief")
    with db_session_factory() as db:
        cadet = db.scalar(select(User).where(User.username == "cadet_9")).id
    # Deactivating ends the user's sessions and blocks login.
    assert client.patch(f"/api/admin/users/{cadet}", json={"is_active": False}, headers=csrf_headers(client)).status_code == 200
    assert login(client, "cadet_9").status_code == 401
    login(client, "chief")
    assert client.patch(f"/api/admin/users/{cadet}", json={"is_active": True}, headers=csrf_headers(client)).status_code == 200
    # Password reset gives a temporary password; the old one stops working.
    temporary = client.post(f"/api/admin/users/{cadet}/reset-password", headers=csrf_headers(client)).json()["temporary_password"]
    assert login(client, "cadet_9").status_code == 401
    assert login(client, "cadet_9", temporary).status_code == 200
    login(client, "chief")
    assert client.post(f"/api/admin/users/{cadet}/end-sessions", headers=csrf_headers(client)).json()["ended"] == 1
    # Deleting needs the username typed exactly.
    assert client.request("DELETE", f"/api/admin/users/{cadet}", json={"confirm": "cadet"}, headers=csrf_headers(client)).status_code == 422
    assert client.request("DELETE", f"/api/admin/users/{cadet}", json={"confirm": "cadet_9"}, headers=csrf_headers(client)).status_code == 200
    with db_session_factory() as db:
        assert db.scalar(select(User).where(User.username == "cadet_9")) is None
        deleted = db.scalar(select(AuditLog).where(AuditLog.action == "admin.user.deleted"))
        assert deleted.details_json["username"] == "cadet_9"


def test_settings_are_validated_and_audited(client, db_session_factory):
    admin_client(client, db_session_factory)
    view = client.get("/api/admin/settings").json()
    keys = {s["key"] for s in view["editable"]}
    assert {"maintenance_mode", "session_idle_minutes", "keep_network_days", "daily_backup", "log_level"} <= keys
    assert all("secret" not in str(r["value"]).lower() for r in view["read_only"])
    bad = client.put("/api/admin/settings", json={"values": {"session_idle_minutes": 2, "log_level": "DEBUG"}}, headers=csrf_headers(client))
    assert bad.status_code == 422
    assert client.put("/api/admin/settings", json={"values": {"nope": 1}}, headers=csrf_headers(client)).status_code == 422
    good = client.put("/api/admin/settings", json={"values": {"session_idle_minutes": 45, "alert_group_minutes": 5}}, headers=csrf_headers(client))
    assert good.status_code == 200
    values = {s["key"]: s["value"] for s in good.json()["editable"]}
    assert values["session_idle_minutes"] == 45 and values["log_level"] == "INFO"  # the bad batch changed nothing
    assert client.get("/api/auth/sessions").json()["idle_minutes"] == 45
    with db_session_factory() as db:
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "admin.settings.changed"))
        assert entry.details_json["session_idle_minutes"] == {"from": 30, "to": 45}


def test_registration_can_be_switched_off(client, db_session_factory):
    admin_client(client, db_session_factory)
    client.put("/api/admin/settings", json={"values": {"allow_registration": False}}, headers=csrf_headers(client))
    client.cookies.delete("cg_access")
    response = register(client, "late_comer", "late@example.com")
    assert response.status_code == 403
    assert "administrator" in response.json()["detail"]


def test_maintenance_mode_lets_only_admins_in(client, db_session_factory):
    make_admin(client, db_session_factory)
    client.cookies.delete("cg_access")
    register(client, "cadet_2", "c2@example.com")
    complete_onboarding(client)
    login(client, "chief")
    client.put("/api/admin/settings", json={"values": {"maintenance_mode": True, "maintenance_message": "Back at 5 pm."}},
               headers=csrf_headers(client))
    assert client.get("/").status_code == 200
    assert "Maintenance mode is on" in client.get("/").text   # the banner reminds the admin
    # A trainee who is already logged in is stopped on pages, API calls and new logins.
    login(client, "cadet_2")
    assert login(client, "cadet_2").status_code == 503
    client.cookies.delete("cg_access")
    page = client.get("/missions")
    assert page.status_code == 503 and "Back at 5 pm." in page.text and page.headers["retry-after"] == "300"
    api = client.get("/api/auth/me")
    assert api.status_code == 503 and api.json()["maintenance"] is True
    assert client.get("/login").status_code == 200 and client.get("/api/health").status_code == 200
    with pytest.raises(WebSocketDisconnect) as closed:  # the CyberGuard Terminal is closed too
        with client.websocket_connect("/ws/terminal") as socket:
            socket.receive_text()
    assert closed.value.code == 1013  # "try again later"
    login(client, "chief")
    client.put("/api/admin/settings", json={"values": {"maintenance_mode": False}}, headers=csrf_headers(client))
    assert login(client, "cadet_2").status_code == 200


def test_backup_and_restore_round_trip(client, db_session_factory):
    admin_client(client, db_session_factory)
    client.post("/api/admin/users", json={"username": "keeper", "email": "keeper@example.com"}, headers=csrf_headers(client))
    made = client.post("/api/admin/backups", headers=csrf_headers(client))
    assert made.status_code == 201
    backup = made.json()
    assert backup["reason"] == "manual" and backup["tables"]["users"] == 2
    # Change data after the backup: add one user, delete another.
    client.post("/api/admin/users", json={"username": "newcomer", "email": "new@example.com"}, headers=csrf_headers(client))
    keeper = client.get("/api/admin/users", params={"q": "keeper"}).json()["users"][0]["id"]
    client.request("DELETE", f"/api/admin/users/{keeper}", json={"confirm": "keeper"}, headers=csrf_headers(client))
    # Restore needs the word RESTORE and maintenance mode.
    path = f"/api/admin/backups/{backup['name']}/restore"
    assert client.post(path, json={"confirm": "yes"}, headers=csrf_headers(client)).status_code == 422
    assert client.post(path, json={"confirm": "RESTORE"}, headers=csrf_headers(client)).status_code == 409
    client.put("/api/admin/settings", json={"values": {"maintenance_mode": True}}, headers=csrf_headers(client))
    restored = client.post(path, json={"confirm": "RESTORE"}, headers=csrf_headers(client))
    assert restored.status_code == 200, restored.text
    assert restored.json()["safety_backup"].endswith("-pre-restore.zip")
    with db_session_factory() as db:
        names = set(db.scalars(select(User.username)))
        assert names == {"chief", "keeper"}
        assert db.scalar(select(AuditLog).where(AuditLog.action == "admin.backup.restored")) is not None
    settings_service.clear_cache()
    with db_session_factory() as db:
        assert settings_service.get(db, "maintenance_mode") is True  # stays on until the admin checks
    listed = client.get("/api/admin/backups")
    assert listed.status_code in (200, 401)  # the admin's own session may predate the backup


def test_backup_files_download_upload_and_name_safety(client, db_session_factory):
    admin_client(client, db_session_factory)
    name = client.post("/api/admin/backups", headers=csrf_headers(client)).json()["name"]
    download = client.get(f"/api/admin/backups/{name}/download")
    assert download.status_code == 200
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["format"] == "cyberguard-backup"
        first = json.loads(archive.read("tables/users.jsonl").splitlines()[0])
        assert first["username"] == "chief" and first["password_hash"].startswith("$argon2")
    for bad in ("../cyberguard.db", "..%2F.env", "cyberguard-backup-x.zip", ".env"):
        assert client.get(f"/api/admin/backups/{bad}/download").status_code in (404, 422), bad
    # Uploads must be real CyberGuard backups.
    upload = lambda data: client.post("/api/admin/backups/upload", content=data,  # noqa: E731
                                      headers={**csrf_headers(client), "Content-Type": "application/octet-stream"})
    assert upload(b"not a zip").status_code == 422
    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as archive:
        archive.writestr("manifest.json", json.dumps({"format": "cyberguard-backup"}))
        archive.writestr("../../evil.py", "print('x')")
    assert upload(evil.getvalue()).status_code == 422
    accepted = upload(download.content)
    assert accepted.status_code == 201 and accepted.json()["name"].endswith("-uploaded.zip")
    assert len(client.get("/api/admin/backups").json()["backups"]) == 2
    assert client.request("DELETE", f"/api/admin/backups/{name}", headers=csrf_headers(client)).status_code == 200


def test_archiving_moves_old_data_out_of_the_database(client, db_session_factory):
    admin_client(client, db_session_factory)
    old = utcnow() - timedelta(days=45)
    with db_session_factory() as db:
        for i, when in enumerate((old, utcnow())):
            row = NetworkData(ts=when, client_ip=f"100.64.0.{i}", method="GET", path="/", status=200)
            db.add(row)
            db.flush()
            db.add(Detection(network_data_id=row.id, label="normal", confidence=0.9, risk_score=1, risk="Low",
                             model_version=1, votes_json={}))
        db.add(AuditLog(action="old.entry", created_at=utcnow() - timedelta(days=400)))
        user_id = db.scalar(select(User.id))
        db.add(Notification(user_id=user_id, kind="system", title="old", body="", created_at=utcnow() - timedelta(days=100)))
        db.commit()
    result = client.post("/api/admin/archive", headers=csrf_headers(client)).json()
    assert result["network_data"] == 1 and result["detections"] == 1 and result["audit_logs"] == 1
    assert result["notifications_deleted"] == 1
    with db_session_factory() as db:
        assert db.scalar(select(func.count()).select_from(NetworkData)) == 1
        assert db.scalar(select(func.count()).select_from(Detection)) == 1
    archives = client.get("/api/admin/backups").json()["archives"]
    assert archives[0]["name"] == result["file"]
    content = client.get(f"/api/admin/archives/{result['file']}/download").content
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        assert json.loads(archive.read("tables/network_data.jsonl"))["client_ip"] == "100.64.0.0"
    # Nothing old left: a second run makes no file.
    assert client.post("/api/admin/archive", headers=csrf_headers(client)).json()["file"] is None


def test_daily_job_backs_up_once_a_day_and_keeps_the_newest(db_session_factory):
    now = utcnow()
    with db_session_factory() as db:
        settings_service._store(db, "keep_backups", 2, None)
        db.commit()
    settings_service.clear_cache()
    made = []
    for day in range(4):
        done = backup_service.run_daily(db_session_factory, now + timedelta(days=day))
        made.append(done.get("backup"))
        # A second call the same day does nothing.
        assert "backup" not in backup_service.run_daily(db_session_factory, now + timedelta(days=day, hours=1))
    assert all(made)
    autos = [b for b in backup_service.list_backups() if b["reason"] == "auto"]
    assert len(autos) == 2


def test_logs_and_audit_export(client, db_session_factory):
    admin_client(client, db_session_factory)
    import logging
    logging.getLogger("cyberguard.test").warning("Disk nearly full on purpose")
    app_log = client.get("/api/admin/logs/app", params={"level": "WARNING", "q": "nearly full"}).json()
    assert app_log["entries"] and app_log["entries"][0]["level"] == "WARNING"
    audit = client.get("/api/admin/logs/audit", params={"action": "auth.", "days": 1}).json()
    assert audit["total"] >= 1 and all(e["action"].startswith("auth.") for e in audit["entries"])
    with db_session_factory() as db:
        db.add(AuditLog(action="test.formula", details_json={"x": 1}, ip="=cmd|' /C calc'!A0"))
        db.commit()
    csv_text = client.get("/api/admin/logs/audit.csv").text
    assert "'=cmd" in csv_text  # a spreadsheet will not run it as a formula


def test_model_versions_listed(client, db_session_factory):
    admin_client(client, db_session_factory)
    data = client.get("/api/admin/models").json()
    assert data["versions"] == [] and data["active"] is None
    assert client.post("/api/admin/models/99/activate", headers=csrf_headers(client)).status_code == 409
