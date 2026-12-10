"""
Reports (report FR 3.2.7): building from real data, the three export formats, scope rules,
custom date checks and scheduled generation.
"""

from datetime import timedelta

from sqlalchemy import select

from app.models.alerts import Alert
from app.models.gamification import Notification
from app.models.lab import AttackRun, Detection, NetworkData
from app.models.reports import Report, ReportSchedule
from app.models.user import User, utcnow
from app.services import report_service
from tests.conftest import complete_onboarding, csrf_headers, register


def seed(db_session_factory):
    with db_session_factory() as db:
        user = db.scalar(select(User))
        run = AttackRun(user_id=user.id, attack_type="sqli", params_json={"intensity": 3, "duration": 30, "target": "search"},
                        status="completed", summary_json={"requests": 120, "detection_rate": 0.95, "false_alarm_rate": 0.02,
                                                          "time_to_detect": 1.5})
        db.add(run)
        db.flush()
        row = NetworkData(run_id=run.id, ts=utcnow(), client_ip="203.0.113.40", method="GET", path="/search",
                          payload="' OR 1=1--", status=200, true_label="sqli")
        db.add(row)
        db.flush()
        db.add(Detection(network_data_id=row.id, run_id=run.id, label="sqli", confidence=0.99, risk_score=94,
                         risk="Critical", model_version=2))
        db.add(Alert(run_id=run.id, owner_id=user.id, source_ip="203.0.113.40", attack_type="sqli", severity="Critical",
                     risk_score=94, count=57, first_seen=utcnow(), last_seen=utcnow(), status="resolved",
                     acknowledged_at=utcnow() + timedelta(minutes=4), escalated=True))
        db.commit()


def post(client, path, body):
    return client.post(path, json=body, headers=csrf_headers(client))


def test_generate_and_download_every_format(client, db_session_factory):
    register(client)
    complete_onboarding(client)
    seed(db_session_factory)
    created = post(client, "/api/reports", {"kind": "weekly"})
    assert created.status_code == 201, created.text
    report = client.get(f"/api/reports/{created.json()['id']}").json()
    c = report["content"]
    assert c["headline"] == {"simulations": 1, "requests": 1, "flagged_requests": 1, "alerts": 1, "critical": 1,
                             "escalated": 1, "resolved_share": 1.0}
    assert c["detection_quality"][0]["detection_rate"] == 0.95 and c["alerts"]["mean_minutes_to_acknowledge"] == 4.0
    assert c["top_sources"][0] == {"ip": "203.0.113.40", "requests": 57, "type": "SQL Injection"}
    assert c["recommendations"][0]["actions"]

    rid = created.json()["id"]
    page = client.get(f"/api/reports/{rid}/download.html")
    assert page.status_code == 200 and "<script" not in page.text and "203.0.113.40" in page.text
    assert "attachment" in page.headers["content-disposition"]
    sheet = client.get(f"/api/reports/{rid}/download.csv").text
    assert sheet.startswith("CyberGuard report,") and "203.0.113.40,57,SQL Injection" in sheet
    pdf = client.get(f"/api/reports/{rid}/download.pdf")
    assert pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"
    assert len(client.get("/api/reports").json()) == 1


def test_scope_and_validation(client, db_session_factory):
    register(client)
    complete_onboarding(client)
    assert post(client, "/api/reports", {"kind": "weekly", "scope": "all"}).status_code == 403  # not an admin
    assert post(client, "/api/reports", {"kind": "yearly"}).status_code == 422
    now = utcnow()
    assert post(client, "/api/reports", {"kind": "custom", "start": now.isoformat(),
                                         "end": (now - timedelta(days=1)).isoformat()}).status_code == 422
    assert post(client, "/api/reports", {"kind": "custom", "start": (now - timedelta(days=400)).isoformat(),
                                         "end": now.isoformat()}).status_code == 422
    ok = post(client, "/api/reports", {"kind": "custom", "start": (now - timedelta(days=3)).isoformat(), "end": now.isoformat()})
    assert ok.status_code == 201 and ok.json()["kind"] == "custom"
    # Another user cannot open it.
    client.post("/api/auth/logout", headers=csrf_headers(client))
    client.cookies.clear()
    client.get("/login")
    register(client, username="someone_else", email="else@example.com")
    complete_onboarding(client)
    assert client.get(f"/api/reports/{ok.json()['id']}").status_code == 404


def test_scheduled_reports_are_made_and_announced(client, db_session_factory):
    register(client)
    complete_onboarding(client)
    created = post(client, "/api/reports/schedules", {"kind": "daily", "hour": 9})
    assert created.status_code == 201
    with db_session_factory() as db:
        schedule = db.scalar(select(ReportSchedule))
        first_due = schedule.next_run_at
        assert first_due > utcnow()
    assert report_service.run_due(db_session_factory, now=first_due - timedelta(minutes=1)) == 0
    assert report_service.run_due(db_session_factory, now=first_due + timedelta(minutes=1)) == 1
    with db_session_factory() as db:
        report = db.scalar(select(Report))
        assert report.schedule_id is not None and report.kind == "daily"
        assert db.scalar(select(ReportSchedule)).next_run_at > first_due
        assert db.scalar(select(Notification).where(Notification.title == "Your daily report is ready"))
    assert post(client, f"/api/reports/schedules/{created.json()['id']}/cancel", {}).status_code == 200
    assert client.get("/api/reports/schedules").json() == []


def test_next_run_lands_on_the_right_day():
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo
    india = ZoneInfo("Asia/Kolkata")
    wednesday = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
    weekly = report_service.next_run("weekly", 9, india, wednesday).astimezone(india)
    monthly = report_service.next_run("monthly", 9, india, wednesday).astimezone(india)
    assert weekly.weekday() == 0 and weekly.hour == 9 and weekly.date().isoformat() == "2026-12-14"
    assert monthly.day == 1 and monthly.month == 1 and monthly.year == 2027
