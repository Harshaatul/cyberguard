"""
Alerts (report FR 3.2.6): grouping, severity bands, automatic escalation of critical alerts,
notifications, acknowledge / escalate / resolve, search filters, privacy and the dashboard.
"""

from datetime import timedelta

from sqlalchemy import select

from app.models.alerts import Alert
from app.models.gamification import Notification
from app.models.lab import AttackRun, Detection, NetworkData
from app.models.user import Role, User, utcnow
from app.services import alert_service
from tests.conftest import complete_onboarding, csrf_headers, register


def flagged(db, run_id, ip, label, risk, seconds=0, n=1):
    pairs = []
    for i in range(n):
        row = NetworkData(run_id=run_id, ts=utcnow() + timedelta(seconds=seconds + i), client_ip=ip, method="GET",
                          path="/search", payload="' OR 1=1--", status=200, true_label=label)
        db.add(row)
        db.flush()
        detection = Detection(network_data_id=row.id, run_id=run_id, label=label, confidence=0.9, risk_score=risk,
                              risk="High", model_version=2, votes_json={"rf": label})
        db.add(detection)
        pairs.append((row, detection))
    db.flush()
    return pairs


def setup_users(client, db_session_factory):
    register(client)
    complete_onboarding(client)
    with db_session_factory() as db:
        trainee = db.scalar(select(User))
        admin = User(username="chief", email="chief@example.com", password_hash="x", role=Role.ADMIN)
        db.add(admin)
        run = AttackRun(user_id=trainee.id, attack_type="sqli", params_json={}, status="running")
        db.add(run)
        db.commit()
        return trainee.id, admin.id, run.id


def test_detections_are_grouped_into_alerts(client, db_session_factory):
    trainee, admin, run = setup_users(client, db_session_factory)
    with db_session_factory() as db:
        alert_service.on_detections(db, flagged(db, run, "203.0.113.9", "sqli", 62, n=5))
        alert_service.on_detections(db, flagged(db, run, "203.0.113.9", "sqli", 70, seconds=10, n=3))
        alert_service.on_detections(db, flagged(db, run, "198.18.0.1", "ddos", 45))
        alert_service.on_detections(db, flagged(db, run, "100.64.0.1", "normal", 5))  # Normal: no alert
        db.commit()
        alerts = list(db.scalars(select(Alert).order_by(Alert.id)))
        assert [(a.attack_type, a.count, a.severity, a.risk_score) for a in alerts] == [
            ("sqli", 8, "High", 70), ("ddos", 1, "Medium", 45)]
        assert alerts[0].owner_id == trainee and not alerts[0].escalated
        owner_notes = db.scalars(select(Notification).where(Notification.user_id == trainee,
                                                            Notification.kind == "alert")).all()
        assert len(owner_notes) == 2  # one per NEW alert, not one per request


def test_a_quiet_gap_starts_a_new_alert(client, db_session_factory):
    _trainee, _admin, run = setup_users(client, db_session_factory)
    with db_session_factory() as db:
        alert_service.on_detections(db, flagged(db, run, "203.0.113.9", "xss", 50))
        alert_service.on_detections(db, flagged(db, run, "203.0.113.9", "xss", 50, seconds=600))
        db.commit()
        assert len(db.scalars(select(Alert)).all()) == 2


def test_critical_alerts_escalate_to_admins_automatically(client, db_session_factory):
    _trainee, admin, run = setup_users(client, db_session_factory)
    with db_session_factory() as db:
        alert_service.on_detections(db, flagged(db, run, "203.0.113.9", "brute_force", 92, n=3))
        db.commit()
        alert = db.scalar(select(Alert))
        assert alert.severity == "Critical" and alert.escalated
        escalations = db.scalars(select(Notification).where(Notification.user_id == admin)).all()
        assert len(escalations) == 1 and escalations[0].title.startswith("Escalated: Brute Force")


def test_alert_api_actions_search_and_privacy(client, db_session_factory):
    _trainee, _admin, run = setup_users(client, db_session_factory)
    with db_session_factory() as db:
        alert_service.on_detections(db, flagged(db, run, "203.0.113.9", "sqli", 65, n=2))
        alert_service.on_detections(db, flagged(db, run, "198.18.0.5", "ddos", 45))
        db.commit()
        sqli = db.scalar(select(Alert).where(Alert.attack_type == "sqli")).id

    listing = client.get("/api/alerts", params={"status": "open"}).json()
    assert listing["total"] == 2
    assert client.get("/api/alerts", params={"severity": "High"}).json()["total"] == 1
    assert client.get("/api/alerts", params={"q": "198.18"}).json()["alerts"][0]["attack_type"] == "ddos"
    detail = client.get(f"/api/alerts/{sqli}").json()
    assert detail["sample"]["payload"] == "' OR 1=1--" and detail["recommendations"]

    post = lambda action, note="": client.post(f"/api/alerts/{sqli}/{action}", json={"note": note},  # noqa: E731
                                               headers=csrf_headers(client))
    assert post("acknowledge", "checked the search logs").json()["status"] == "acknowledged"
    assert post("escalate").json()["escalated"] is True
    assert post("escalate").status_code == 409
    resolved = post("resolve", "parameterised the query").json()
    assert resolved["status"] == "resolved" and "parameterised" in resolved["note"]
    assert post("acknowledge").status_code == 409
    assert client.get("/api/alerts", params={"status": "resolved"}).json()["total"] == 1

    board = client.get("/api/alerts/dashboard", params={"minutes": 60}).json()
    assert board["open"]["Medium"] == 1 and len(board["timeline"]) == 60
    assert {t["attack_type"] for t in board["by_type"]} == {"sqli", "ddos"}
    assert "database" in board["system"]

    # Another trainee cannot see this trainee's alerts.
    client.post("/api/auth/logout", headers=csrf_headers(client))
    client.cookies.clear()
    client.get("/login")
    register(client, username="other_user", email="other@example.com")
    complete_onboarding(client)
    assert client.get("/api/alerts", params={"status": ""}).json()["total"] == 0
    assert client.get(f"/api/alerts/{sqli}").status_code == 404


def test_events_page_needs_login(client):
    assert client.get("/events", follow_redirects=False).status_code in (302, 303, 307)


def test_a_ddos_is_one_alert_for_the_whole_botnet(client, db_session_factory):
    _trainee, admin, run = setup_users(client, db_session_factory)
    with db_session_factory() as db:
        for bot in range(30):
            alert_service.on_detections(db, flagged(db, run, f"198.18.0.{bot + 1}", "ddos", 85, seconds=bot % 5))
        db.commit()
        alerts = db.scalars(select(Alert)).all()
        assert len(alerts) == 1
        assert alerts[0].source_ip == "botnet" and alerts[0].source_count == 30 and alerts[0].count == 30
        escalations = db.scalars(select(Notification).where(Notification.user_id == admin)).all()
        assert len(escalations) == 1  # one escalation, not one per bot
