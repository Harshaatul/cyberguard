"""
Alerting and response (report FR 3.2.6) and the security dashboard's numbers (section 3.3.1).

on_detections() is called by the lab's collector after every batch of verdicts:
- every request the AI flags (anything but Normal) feeds an alert for (source IP, attack type);
- an open alert seen again within the alert grouping time (Admin Panel, 2 minutes by default) grows (count, last seen, highest risk) instead of
  a new alert being created;
- severity follows the report's bands on the highest risk score: Critical >= 80, High 60-79,
  Medium 40-59, Low < 40;
- a NEW alert notifies the person who launched the simulation; a Critical alert is escalated
  automatically and every administrator is notified.

Recommendations are advice for a human. CyberGuard never blocks, deletes or changes anything by
itself (report section 1.4.2: automatic remediation is out of scope).
"""

from collections import Counter
from datetime import timedelta

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.ml.predict import ACTIONS, CLASS_NAMES, risk_level
from app.models.alerts import SEVERITIES, Alert, AlertStatus
from app.models.gamification import Notification
from app.models.lab import AttackRun, Detection, NetworkData
from app.models.user import Role, User, utcnow
from app.services.audit_service import log_action



class AlertError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


def _notify(db: Session, user_ids: set[int], title: str, body: str, link: str) -> None:
    for user_id in user_ids:
        db.add(Notification(user_id=user_id, kind="alert", title=title[:120], body=body[:255], link=link))


def on_detections(db: Session, pairs: list[tuple[NetworkData, Detection]]) -> list[Alert]:
    """Turn flagged requests into alerts. Returns the alerts that were created or updated."""
    flagged = [(row, d) for row, d in pairs if d.label != "normal"]
    if not flagged:
        return []
    now = utcnow()
    from app.services import settings_service
    group_minutes = int(settings_service.get(db, "alert_group_minutes"))
    owners = dict(db.execute(select(AttackRun.id, AttackRun.user_id).where(
        AttackRun.id.in_({row.run_id for row, _ in flagged if row.run_id}))).all())
    admins = set(db.scalars(select(User.id).where(User.role == Role.ADMIN, User.is_active.is_(True))))
    touched: dict[tuple, Alert] = {}
    for row, detection in flagged:
        # A DDoS comes from many addresses at once: group the whole botnet into one alert.
        source = "botnet" if detection.label == "ddos" else row.client_ip
        key = (source, detection.label, row.run_id)
        alert = touched.get(key) or db.scalar(
            select(Alert).where(Alert.source_ip == source, Alert.attack_type == detection.label,
                                Alert.status.in_(AlertStatus.OPEN),
                                Alert.run_id.is_(None) if row.run_id is None else Alert.run_id == row.run_id,
                                Alert.last_seen >= row.ts - timedelta(minutes=group_minutes))
            .order_by(Alert.id.desc()))
        if alert is None:
            alert = Alert(run_id=row.run_id, owner_id=owners.get(row.run_id), source_ip=source,
                          source_count=1, sources_json=[row.client_ip],
                          attack_type=detection.label, severity=risk_level(detection.risk_score),
                          risk_score=detection.risk_score, count=1, first_seen=row.ts, last_seen=row.ts,
                          status=AlertStatus.NEW, model_version=detection.model_version, sample_request_id=row.id,
                          recommendations_json=ACTIONS.get(detection.label, []))
            db.add(alert)
            db.flush()
            name = CLASS_NAMES.get(detection.label, detection.label)
            if alert.owner_id:
                _notify(db, {alert.owner_id}, f"Alert: {name} from {source}",
                        f"{alert.severity} risk ({alert.risk_score}/100). Review it in Security Events.",
                        f"/events?alert={alert.id}")
        else:
            alert.count += 1
            alert.last_seen = max(alert.last_seen, row.ts)
            if row.client_ip not in alert.sources_json:
                alert.source_count += 1
                if len(alert.sources_json) < 200:
                    alert.sources_json = [*alert.sources_json, row.client_ip]
            if detection.risk_score > alert.risk_score:
                alert.risk_score = detection.risk_score
                alert.severity = risk_level(detection.risk_score)
                alert.sample_request_id = row.id
        if alert.severity == "Critical" and not alert.escalated:
            _escalate(db, alert, admins, actor=None, reason="automatic: critical risk")
        touched[key] = alert
    db.flush()
    return list(touched.values())


def _escalate(db: Session, alert: Alert, admins: set[int], actor: User | None, reason: str) -> None:
    alert.escalated, alert.escalated_at = True, utcnow()
    name = CLASS_NAMES.get(alert.attack_type, alert.attack_type)
    _notify(db, admins - ({actor.id} if actor else set()), f"Escalated: {name} from {alert.source_ip}",
            f"{alert.severity} ({alert.risk_score}/100), {alert.count} requests. {reason}.", f"/events?alert={alert.id}")
    log_action(db, "alert.escalated", actor_id=actor.id if actor else None, target_type="alert", target_id=alert.id,
               details={"reason": reason, "severity": alert.severity})


# -------------------------------------------------------------------- reading

def _visible(user: User):
    """Admins see every alert; others see alerts from their own simulations and from manual testing."""
    if user.is_admin:
        return True
    return or_(Alert.owner_id == user.id, Alert.run_id.is_(None))


def view(alert: Alert) -> dict:
    return {
        "id": alert.id, "run_id": alert.run_id, "source_ip": alert.source_ip, "source_count": alert.source_count,
        "sources": alert.sources_json[:20], "attack_type": alert.attack_type,
        "name": CLASS_NAMES.get(alert.attack_type, alert.attack_type), "severity": alert.severity,
        "risk_score": alert.risk_score, "count": alert.count, "first_seen": alert.first_seen.isoformat(),
        "last_seen": alert.last_seen.isoformat(), "status": alert.status, "escalated": alert.escalated,
        "acknowledged_by": alert.acknowledger.username if alert.acknowledger else None,
        "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
        "note": alert.note, "owner": alert.owner.username if alert.owner else None,
        "model_version": alert.model_version, "recommendations": alert.recommendations_json,
    }


def search(db: Session, user: User, severity: str | None = None, attack_type: str | None = None,
           status: str | None = None, q: str | None = None, since=None, until=None,
           page: int = 1, per_page: int = 25) -> dict:
    query = select(Alert).where(_visible(user))
    if severity in SEVERITIES:
        query = query.where(Alert.severity == severity)
    if attack_type:
        query = query.where(Alert.attack_type == attack_type)
    if status == "open":
        query = query.where(Alert.status.in_(AlertStatus.OPEN))
    elif status == "escalated":
        query = query.where(Alert.escalated.is_(True))
    elif status in AlertStatus.ALL:
        query = query.where(Alert.status == status)
    if q:
        text = f"%{q.strip()[:45]}%"
        # Also look inside a botnet alert's list of addresses.
        query = query.where(or_(Alert.source_ip.like(text), cast(Alert.sources_json, String).like(text)))
    if since:
        query = query.where(Alert.last_seen >= since)
    if until:
        query = query.where(Alert.first_seen <= until)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(Alert.last_seen.desc(), Alert.id.desc())
                      .offset((max(1, page) - 1) * per_page).limit(per_page))
    return {"total": total, "page": page, "per_page": per_page, "alerts": [view(a) for a in rows]}


def detail(db: Session, user: User, alert_id: int) -> dict:
    alert = _get(db, user, alert_id)
    out = view(alert)
    sample = db.get(NetworkData, alert.sample_request_id) if alert.sample_request_id else None
    if sample is not None:
        d = sample.detection
        out["sample"] = {"ts": sample.ts.isoformat(), "method": sample.method, "path": sample.path,
                         "payload": sample.payload[:500], "status": sample.status, "context": sample.context_json,
                         "confidence": d.confidence if d else None, "votes": d.votes_json if d else {}}
    return out


def _get(db: Session, user: User, alert_id: int) -> Alert:
    alert = db.scalar(select(Alert).where(Alert.id == alert_id, _visible(user)))
    if alert is None:
        raise AlertError(404, "No such alert.")
    return alert


def act(db: Session, user: User, alert_id: int, action: str, note: str, ip: str) -> dict:
    alert = _get(db, user, alert_id)
    now = utcnow()
    if note:
        alert.note = (alert.note + ("\n" if alert.note else "") + f"[{now:%d %b %H:%M}] {user.username}: {note}")[:4000]
    if action == "acknowledge":
        if alert.status == AlertStatus.RESOLVED:
            raise AlertError(409, "This alert is already resolved.")
        alert.status, alert.acknowledged_by, alert.acknowledged_at = AlertStatus.ACKNOWLEDGED, user.id, now
    elif action == "resolve":
        alert.status, alert.resolved_at = AlertStatus.RESOLVED, now
        if alert.acknowledged_by is None:
            alert.acknowledged_by, alert.acknowledged_at = user.id, now
    elif action == "escalate":
        if alert.escalated:
            raise AlertError(409, "This alert is already escalated.")
        admins = set(db.scalars(select(User.id).where(User.role == Role.ADMIN, User.is_active.is_(True))))
        _escalate(db, alert, admins, actor=user, reason=f"by {user.username}")
    elif action != "note":
        raise AlertError(422, "Unknown action.")
    log_action(db, f"alert.{action}", actor_id=user.id, ip=ip, target_type="alert", target_id=alert.id)
    db.commit()
    return view(alert)


def dashboard(db: Session, user: User, minutes: int = 60) -> dict:
    """Key metrics, attack timeline (alerts per minute), risk distribution and system status."""
    from app.services import lab_service, ml_service
    since = utcnow() - timedelta(minutes=minutes)
    visible = _visible(user)
    open_by_severity = dict(db.execute(select(Alert.severity, func.count()).where(visible, Alert.status.in_(AlertStatus.OPEN))
                                       .group_by(Alert.severity)).all())
    recent = list(db.execute(select(Alert.first_seen, Alert.severity, Alert.attack_type, Alert.count)
                             .where(visible, Alert.last_seen >= since)).all())
    timeline: dict[int, Counter] = {}
    for first_seen, severity, _type, _count in recent:
        minute = int((first_seen - since).total_seconds() // 60)
        timeline.setdefault(max(0, minute), Counter())[severity] += 1
    by_type = Counter()
    requests_by_type = Counter()
    for _first, _severity, attack_type, count in recent:
        by_type[attack_type] += 1
        requests_by_type[attack_type] += count
    version = ml_service.active_version(db)
    lab = lab_service.lab
    from app.config import get_settings
    detections_window = db.scalar(select(func.count()).select_from(Detection).where(Detection.created_at >= since)) or 0
    return {
        "minutes": minutes,
        "open": {s: open_by_severity.get(s, 0) for s in SEVERITIES},
        "escalated_open": db.scalar(select(func.count()).select_from(Alert).where(
            visible, Alert.escalated.is_(True), Alert.status.in_(AlertStatus.OPEN))) or 0,
        "alerts_window": len(recent),
        "timeline": [{"minute": m, **{s: timeline.get(m, Counter()).get(s, 0) for s in SEVERITIES}}
                     for m in range(minutes)],
        "by_type": [{"attack_type": t, "name": CLASS_NAMES.get(t, t), "alerts": n, "requests": requests_by_type[t]}
                    for t, n in by_type.most_common()],
        "system": {
            "practice_site": bool(lab.server and lab.server.started),
            "detector": {**lab.collector.stats},
            "detections_window": detections_window,
            "model": {"version": version.version, "trained_at": version.trained_at} if version else None,
            "database": "MySQL" if get_settings().database_url.startswith("mysql") else "SQLite",
            "running_simulation": lab.engine.run_id if lab.engine is not None and lab.engine.is_alive() else None,
        },
    }
