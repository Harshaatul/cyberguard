"""
Security reports (report FR 3.2.7): daily / weekly / monthly / custom reports, exported as
HTML, CSV or PDF, and generated automatically on a schedule.

A report is computed ONCE from the database (build) and its numbers are saved with it, so a
report downloaded next month still says exactly what it said when it was made. The three file
formats are drawn from those saved numbers.

Scope: a trainee's report covers their own simulations and alerts (plus manual testing); an
administrator can also make a whole-system report.
"""

import csv
import html
import io
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from statistics import mean
from zoneinfo import ZoneInfo

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.ml.predict import ACTIONS, CLASS_NAMES
from app.models.academy import QuizAttempt, UserLessonProgress
from app.models.alerts import SEVERITIES, Alert
from app.models.gamification import Notification, XPLedger
from app.models.lab import AttackRun, Detection, NetworkData
from app.models.missions import UserMission
from app.models.reports import Report, ReportSchedule
from app.models.user import User, utcnow
from app.services.audit_service import log_action

logger = logging.getLogger("cyberguard.reports")
PERIODS = {"daily": timedelta(days=1), "weekly": timedelta(days=7), "monthly": timedelta(days=30)}
MAX_CUSTOM_DAYS = 366


class ReportError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


# -------------------------------------------------------------------- building

def _pct(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def build(db: Session, owner: User, start: datetime, end: datetime, scope: str) -> dict:
    """Every number in the report, for the period [start, end)."""
    everyone = scope == "all" and owner.is_admin
    runs_q = select(AttackRun).where(AttackRun.created_at >= start, AttackRun.created_at < end)
    alerts_q = select(Alert).where(Alert.first_seen >= start, Alert.first_seen < end)
    if not everyone:
        runs_q = runs_q.where(AttackRun.user_id == owner.id)
        alerts_q = alerts_q.where(or_(Alert.owner_id == owner.id, Alert.run_id.is_(None)))
    runs = list(db.scalars(runs_q.order_by(AttackRun.created_at)))
    alerts = list(db.scalars(alerts_q))
    run_ids = [r.id for r in runs]

    request_filter = NetworkData.run_id.in_(run_ids) if run_ids else NetworkData.id < 0
    manual = (NetworkData.run_id.is_(None)) & (NetworkData.ts >= start) & (NetworkData.ts < end)
    requests = db.scalar(select(func.count()).select_from(NetworkData).where(or_(request_filter, manual))) or 0
    verdicts = Counter(dict(db.execute(select(Detection.label, func.count()).join(NetworkData, NetworkData.id == Detection.network_data_id)
                                       .where(or_(request_filter, manual)).group_by(Detection.label)).all()))

    simulations = []
    quality: dict[str, list[dict]] = defaultdict(list)
    for run in runs:
        s = run.summary_json or {}
        row = {"id": run.id, "type": run.attack_type, "name": CLASS_NAMES.get(run.attack_type, "Normal traffic"),
               "started": run.created_at.isoformat(), "status": run.status, "user": run.user.username if run.user else None,
               "intensity": run.params_json.get("intensity"), "duration": run.params_json.get("duration"),
               "requests": s.get("requests", run.sent), "detection_rate": s.get("detection_rate"),
               "false_alarm_rate": s.get("false_alarm_rate"), "time_to_detect": s.get("time_to_detect")}
        simulations.append(row)
        if s:
            quality[run.attack_type].append(row)

    def avg(rows, key):
        values = [r[key] for r in rows if r[key] is not None]
        return round(mean(values), 4) if values else None

    detection_quality = [{"type": t, "name": CLASS_NAMES.get(t, "Normal traffic"), "runs": len(rows),
                          "detection_rate": avg(rows, "detection_rate"), "false_alarm_rate": avg(rows, "false_alarm_rate"),
                          "time_to_detect": avg(rows, "time_to_detect")} for t, rows in sorted(quality.items())]

    by_type_severity = Counter((a.attack_type, a.severity) for a in alerts)
    acked = [a for a in alerts if a.acknowledged_at]
    sources = Counter()
    source_type = {}
    for a in alerts:
        name = f"botnet ({a.source_count} addresses)" if a.source_ip == "botnet" else a.source_ip
        sources[name] += a.count
        source_type[name] = a.attack_type

    users = None if everyone else [owner.id]
    def mine(column):
        return True if users is None else column.in_(users)
    training = {
        "lessons_completed": db.scalar(select(func.count()).select_from(UserLessonProgress).where(
            mine(UserLessonProgress.user_id), UserLessonProgress.completed_at >= start, UserLessonProgress.completed_at < end)) or 0,
        "missions_completed": db.scalar(select(func.count()).select_from(UserMission).where(
            mine(UserMission.user_id), UserMission.completed_at >= start, UserMission.completed_at < end)) or 0,
        "quizzes_passed": db.scalar(select(func.count()).select_from(QuizAttempt).where(
            mine(QuizAttempt.user_id), QuizAttempt.passed.is_(True), QuizAttempt.submitted_at >= start, QuizAttempt.submitted_at < end)) or 0,
        # MySQL returns SUM() as a Decimal, which JSON cannot store, so turn it into an int.
        "xp_earned": int(db.scalar(select(func.coalesce(func.sum(XPLedger.xp), 0)).where(
            mine(XPLedger.user_id), XPLedger.created_at >= start, XPLedger.created_at < end)) or 0),
    }

    from app.services import ml_service
    version = ml_service.active_version(db)
    seen_types = sorted({a.attack_type for a in alerts})
    flagged = sum(n for label, n in verdicts.items() if label != "normal")
    return {
        "period": {"start": start.isoformat(), "end": end.isoformat()},
        "scope": "whole system" if everyone else f"{owner.username}'s simulations and manual testing",
        "generated_at": utcnow().isoformat(), "generated_for": owner.username,
        "headline": {
            "simulations": len(runs), "requests": requests, "flagged_requests": flagged,
            "alerts": len(alerts), "critical": sum(a.severity == "Critical" for a in alerts),
            "escalated": sum(a.escalated for a in alerts), "resolved_share": _pct(sum(a.status == "resolved" for a in alerts), len(alerts)),
        },
        "simulations": simulations,
        "detection_quality": detection_quality,
        "verdicts": [{"label": k, "name": CLASS_NAMES.get(k, k), "count": v} for k, v in verdicts.most_common()],
        "alerts": {
            "by_severity": {s: sum(a.severity == s for a in alerts) for s in SEVERITIES},
            "by_type": [{"type": t, "name": CLASS_NAMES.get(t, t), **{s: by_type_severity[(t, s)] for s in SEVERITIES}}
                        for t in seen_types],
            "acknowledged": len(acked), "resolved": sum(a.status == "resolved" for a in alerts),
            "open": sum(a.status != "resolved" for a in alerts),
            "mean_minutes_to_acknowledge": round(mean((a.acknowledged_at - a.first_seen).total_seconds() / 60 for a in acked), 1) if acked else None,
        },
        "top_sources": [{"ip": ip, "requests": n, "type": CLASS_NAMES.get(source_type[ip], source_type[ip])}
                        for ip, n in sources.most_common(10)],
        "model": {"version": version.version, "accuracy": (version.metrics_json.get("metrics") or {}).get("accuracy"),
                  "macro_f1": (version.metrics_json.get("metrics") or {}).get("macro_f1"),
                  "kind": version.metrics_json.get("kind", "random_forest")} if version else None,
        "training": training,
        "recommendations": [{"type": t, "name": CLASS_NAMES.get(t, t), "actions": ACTIONS.get(t, [])} for t in seen_types],
        "notes": [
            "All traffic comes from CyberGuard's Attack Lab and the practice site on this computer.",
            "Source addresses are documentation-only ranges (RFC 5737, RFC 2544, RFC 6598) given to simulated "
            "visitors, so a geographic risk map does not apply to this data.",
            "Recommendations are advice: a person reviews them and decides what to do.",
        ],
    }


def generate(db: Session, owner: User, kind: str, start: datetime | None = None, end: datetime | None = None,
             scope: str = "own", schedule_id: int | None = None) -> Report:
    end = end or utcnow()
    if kind in PERIODS:
        start = end - PERIODS[kind]
    elif kind == "custom":
        if start is None or start >= end:
            raise ReportError(422, "A custom report needs a start date before its end date.")
        if end - start > timedelta(days=MAX_CUSTOM_DAYS):
            raise ReportError(422, "A custom report can cover at most one year.")
    else:
        raise ReportError(422, "Report type must be daily, weekly, monthly or custom.")
    if scope == "all" and not owner.is_admin:
        raise ReportError(403, "Only administrators can make whole-system reports.")
    content = build(db, owner, start, end, scope)
    zone = _zone(owner)
    title = (f"{kind.capitalize()} security report, {start.astimezone(zone):%d %b %Y} to {end.astimezone(zone):%d %b %Y}")
    report = Report(kind=kind, title=title, period_start=start, period_end=end, owner_id=owner.id,
                    scope="all" if scope == "all" and owner.is_admin else "own", schedule_id=schedule_id, content_json=content)
    db.add(report)
    db.flush()
    log_action(db, "report.generated", actor_id=owner.id, target_type="report", target_id=report.id,
               details={"kind": kind, "scheduled": schedule_id is not None})
    db.commit()
    return report


def _zone(user: User):
    try:
        return ZoneInfo(user.profile.timezone if user.profile else "Asia/Kolkata")
    except Exception:  # noqa: BLE001 - an unknown zone name falls back to India time
        return ZoneInfo("Asia/Kolkata")


# -------------------------------------------------------------------- exports

def to_csv(report: Report) -> str:
    c = report.content_json
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["CyberGuard report", report.title])
    w.writerow(["Period start", c["period"]["start"]]); w.writerow(["Period end", c["period"]["end"]])
    w.writerow(["Scope", c["scope"]]); w.writerow([])
    w.writerow(["Headline"]); [w.writerow([k, v]) for k, v in c["headline"].items()]; w.writerow([])
    w.writerow(["Simulations"]); w.writerow(["id", "attack", "started", "intensity_rps", "duration_s", "requests",
                                              "detection_rate", "false_alarm_rate", "time_to_detect_s", "status", "user"])
    for s in c["simulations"]:
        w.writerow([s["id"], s["name"], s["started"], s["intensity"], s["duration"], s["requests"], s["detection_rate"],
                    s["false_alarm_rate"], s["time_to_detect"], s["status"], s["user"]])
    w.writerow([]); w.writerow(["Detection quality by attack"]); w.writerow(["attack", "runs", "detection_rate", "false_alarm_rate", "time_to_detect_s"])
    for q in c["detection_quality"]:
        w.writerow([q["name"], q["runs"], q["detection_rate"], q["false_alarm_rate"], q["time_to_detect"]])
    w.writerow([]); w.writerow(["AI verdicts"]); [w.writerow([v["name"], v["count"]]) for v in c["verdicts"]]
    w.writerow([]); w.writerow(["Alerts by attack and severity"]); w.writerow(["attack", *SEVERITIES])
    for row in c["alerts"]["by_type"]:
        w.writerow([row["name"], *[row[s] for s in SEVERITIES]])
    w.writerow([]); w.writerow(["Top sources"]); w.writerow(["ip", "flagged_requests", "attack"])
    for s in c["top_sources"]:
        w.writerow([s["ip"], s["requests"], s["type"]])
    w.writerow([]); w.writerow(["Training"]); [w.writerow([k, v]) for k, v in c["training"].items()]
    return out.getvalue()


def _fmt(value, kind="num"):
    if value is None:
        return "–"
    if kind == "pct":
        return f"{value * 100:.1f}%"
    if kind == "s":
        return f"{value} s"
    return f"{value:,}" if isinstance(value, int) else str(value)


def to_html(report: Report) -> str:
    """A standalone, printable page (no scripts, no external files)."""
    c, e = report.content_json, html.escape

    def table(head, rows):
        return ("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr></thead><tbody>"
                + "".join("<tr>" + "".join(f"<td>{e(str(v))}</td>" for v in r) + "</tr>" for r in rows)
                + "</tbody></table>") if rows else "<p class='muted'>Nothing in this period.</p>"

    h = c["headline"]
    cards = [("Simulations", h["simulations"]), ("Requests collected", h["requests"]), ("Flagged by the AI", h["flagged_requests"]),
             ("Alerts", h["alerts"]), ("Critical", h["critical"]), ("Escalated", h["escalated"]),
             ("Alerts resolved", _fmt(h["resolved_share"], "pct"))]
    a = c["alerts"]
    model = c["model"]
    sections = [
        "<h2>Summary</h2><div class='cards'>" + "".join(f"<div class='card'><b>{e(str(_fmt(v)))}</b><span>{e(k)}</span></div>" for k, v in cards) + "</div>",
        "<h2>Simulations</h2>" + table(["#", "Attack", "Started (UTC)", "Settings", "Requests", "Caught", "False alarms", "Time to detect"],
            [[s["id"], s["name"], s["started"][:19].replace("T", " "), f"{s['intensity']}/s for {s['duration']} s", _fmt(s["requests"]),
              _fmt(s["detection_rate"], "pct"), _fmt(s["false_alarm_rate"], "pct"), _fmt(s["time_to_detect"], "s")] for s in c["simulations"]]),
        "<h2>Detection quality by attack</h2>" + table(["Attack", "Runs", "Caught (mean)", "False alarms (mean)", "Time to detect (mean)"],
            [[q["name"], q["runs"], _fmt(q["detection_rate"], "pct"), _fmt(q["false_alarm_rate"], "pct"), _fmt(q["time_to_detect"], "s")]
             for q in c["detection_quality"]]),
        "<h2>AI verdicts</h2>" + table(["Verdict", "Requests"], [[v["name"], _fmt(v["count"])] for v in c["verdicts"]]),
        "<h2>Alerts</h2>" + table(["Attack", *SEVERITIES], [[r["name"], *[r[s] for s in SEVERITIES]] for r in a["by_type"]])
        + f"<p>{a['acknowledged']} acknowledged, {a['resolved']} resolved, {a['open']} still open. Mean time to acknowledge: "
          f"{e(_fmt(a['mean_minutes_to_acknowledge']))} min.</p>",
        "<h2>Top sources</h2>" + table(["Source address", "Flagged requests", "Attack"], [[s["ip"], _fmt(s["requests"]), s["type"]] for s in c["top_sources"]]),
        "<h2>Recommended responses</h2>" + ("".join(f"<h3>{e(r['name'])}</h3><ol>" + "".join(f"<li>{e(x)}</li>" for x in r["actions"]) + "</ol>"
                                                    for r in c["recommendations"]) or "<p class='muted'>No attacks in this period.</p>"),
        "<h2>Training activity</h2>" + table(["Lessons completed", "Missions completed", "Quizzes passed", "XP earned"],
            [[c["training"]["lessons_completed"], c["training"]["missions_completed"], c["training"]["quizzes_passed"], _fmt(c["training"]["xp_earned"])]]),
        "<h2>AI model</h2>" + (f"<p>Model v{model['version']} ({e(model['kind'])}): test accuracy {_fmt(model['accuracy'], 'pct')}, macro F1 {e(str(model['macro_f1']))}.</p>"
                                 if model else "<p class='muted'>No model was trained.</p>"),
        "<h2>Notes</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in c["notes"]) + "</ul>",
    ]
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>" + e(report.title) + "</title><style>"
        "body{font-family:Segoe UI,Arial,sans-serif;color:#1d2433;max-width:960px;margin:32px auto;padding:0 20px;line-height:1.45}"
        "h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:2px solid #a9e63e;padding-bottom:4px}"
        "table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #d5dbe6;padding:5px 8px;text-align:left}"
        "th{background:#eef2f8}.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:8px}"
        ".card{border:1px solid #d5dbe6;border-radius:8px;padding:10px}.card b{display:block;font-size:20px}.card span{font-size:12px;color:#5b6678}"
        ".muted{color:#5b6678}.meta{color:#5b6678;font-size:13px}@media print{body{margin:0}}</style></head><body>"
        f"<h1>CyberGuard: {e(report.title)}</h1><p class='meta'>Scope: {e(c['scope'])}. Period (UTC): {e(c['period']['start'][:16].replace('T', ' '))} to "
        f"{e(c['period']['end'][:16].replace('T', ' '))}. Generated {e(c['generated_at'][:16].replace('T', ' '))} UTC for {e(c['generated_for'])}.</p>"
        + "".join(sections) + "</body></html>")


def to_pdf(report: Report) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    c = report.content_json
    styles = getSampleStyleSheet()
    body, h2 = styles["BodyText"], styles["Heading2"]
    e = html.escape
    story = [Paragraph(f"CyberGuard: {e(report.title)}", styles["Title"]),
             Paragraph(f"Scope: {e(c['scope'])}. Period (UTC): {e(c['period']['start'][:16].replace('T', ' '))} to "
                       f"{e(c['period']['end'][:16].replace('T', ' '))}. Generated for {e(c['generated_for'])}.", body), Spacer(1, 4 * mm)]

    def table(head, rows, widths=None):
        if not rows:
            story.append(Paragraph("Nothing in this period.", body))
            return
        data = [head] + [[str(v) for v in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f8")),
                               ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8d0dc")),
                               ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)

    h = c["headline"]
    story.append(Paragraph("Summary", h2))
    table(["Simulations", "Requests", "Flagged", "Alerts", "Critical", "Escalated", "Resolved"],
          [[h["simulations"], h["requests"], h["flagged_requests"], h["alerts"], h["critical"], h["escalated"], _fmt(h["resolved_share"], "pct")]])
    story.append(Paragraph("Simulations", h2))
    table(["#", "Attack", "Started (UTC)", "Requests", "Caught", "False alarms", "Detect in"],
          [[s["id"], s["name"], s["started"][:16].replace("T", " "), s["requests"], _fmt(s["detection_rate"], "pct"),
            _fmt(s["false_alarm_rate"], "pct"), _fmt(s["time_to_detect"], "s")] for s in c["simulations"][:60]])
    story.append(Paragraph("Detection quality by attack", h2))
    table(["Attack", "Runs", "Caught (mean)", "False alarms (mean)", "Time to detect (mean)"],
          [[q["name"], q["runs"], _fmt(q["detection_rate"], "pct"), _fmt(q["false_alarm_rate"], "pct"), _fmt(q["time_to_detect"], "s")]
           for q in c["detection_quality"]])
    story.append(Paragraph("Alerts by attack and severity", h2))
    table(["Attack", *SEVERITIES], [[r["name"], *[r[s] for s in SEVERITIES]] for r in c["alerts"]["by_type"]])
    a = c["alerts"]
    story.append(Paragraph(f"{a['acknowledged']} acknowledged, {a['resolved']} resolved, {a['open']} open. "
                           f"Mean time to acknowledge: {_fmt(a['mean_minutes_to_acknowledge'])} min.", body))
    story.append(Paragraph("Top sources", h2))
    table(["Source address", "Flagged requests", "Attack"], [[s["ip"], s["requests"], s["type"]] for s in c["top_sources"]])
    story.append(Paragraph("Recommended responses", h2))
    for r in c["recommendations"]:
        story.append(Paragraph(f"<b>{e(r['name'])}</b>: " + " ".join(f"{i}. {e(x)}" for i, x in enumerate(r["actions"], 1)), body))
    t = c["training"]
    story.append(Paragraph("Training activity", h2))
    table(["Lessons", "Missions", "Quizzes passed", "XP"], [[t["lessons_completed"], t["missions_completed"], t["quizzes_passed"], t["xp_earned"]]])
    story.append(Paragraph("Notes", h2))
    for note in c["notes"]:
        story.append(Paragraph(f"• {e(note)}", body))
    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                      title=report.title, author="CyberGuard").build(story)
    return out.getvalue()


# -------------------------------------------------------------------- access + schedules

def get_report(db: Session, user: User, report_id: int) -> Report:
    report = db.get(Report, report_id)
    if report is None or (report.owner_id != user.id and not user.is_admin):
        raise ReportError(404, "No such report.")
    return report


def report_view(report: Report) -> dict:
    return {"id": report.id, "kind": report.kind, "title": report.title, "scope": report.scope,
            "period_start": report.period_start.isoformat(), "period_end": report.period_end.isoformat(),
            "created_at": report.created_at.isoformat(), "scheduled": report.schedule_id is not None,
            "owner": report.owner.username if report.owner else None, "headline": report.content_json.get("headline", {})}


def next_run(kind: str, hour: int, zone, after: datetime) -> datetime:
    """The next local `hour`:00 that is due: every day, every Monday, or the 1st of the month."""
    local = after.astimezone(zone)
    candidate = local.replace(hour=hour, minute=0, second=0, microsecond=0)
    while True:
        if candidate > local and (kind == "daily" or (kind == "weekly" and candidate.weekday() == 0)
                                  or (kind == "monthly" and candidate.day == 1)):
            return candidate.astimezone(timezone.utc)
        candidate += timedelta(days=1)


def create_schedule(db: Session, user: User, kind: str, hour: int, scope: str) -> ReportSchedule:
    if kind not in PERIODS:
        raise ReportError(422, "Schedules can be daily, weekly or monthly.")
    if scope == "all" and not user.is_admin:
        raise ReportError(403, "Only administrators can schedule whole-system reports.")
    if db.scalar(select(func.count()).select_from(ReportSchedule).where(ReportSchedule.owner_id == user.id,
                                                                       ReportSchedule.active.is_(True))) >= 5:
        raise ReportError(409, "You can have at most 5 active schedules.")
    schedule = ReportSchedule(owner_id=user.id, kind=kind, hour=max(0, min(23, hour)), scope=scope,
                              next_run_at=next_run(kind, max(0, min(23, hour)), _zone(user), utcnow()))
    db.add(schedule)
    log_action(db, "report.schedule.created", actor_id=user.id, details={"kind": kind, "hour": hour})
    db.commit()
    return schedule


def run_due(session_factory, now: datetime | None = None) -> int:
    """Generate every scheduled report that is due. Returns how many were made."""
    now = now or utcnow()
    made = 0
    with session_factory() as db:
        for schedule in db.scalars(select(ReportSchedule).where(ReportSchedule.active.is_(True), ReportSchedule.next_run_at <= now)):
            owner = db.get(User, schedule.owner_id)
            if owner is None or not owner.is_active:
                schedule.active = False
                continue
            report = generate(db, owner, schedule.kind, end=now, scope=schedule.scope, schedule_id=schedule.id)
            db.add(Notification(user_id=owner.id, kind="system", title=f"Your {schedule.kind} report is ready",
                                body=report.title[:255], link=f"/reports?report={report.id}"))
            schedule.last_run_at = now
            schedule.next_run_at = next_run(schedule.kind, schedule.hour, _zone(owner), now)
            db.commit()
            made += 1
    return made


class Scheduler(threading.Thread):
    """Checks once a minute for scheduled reports that are due, and runs the daily backup and
    data-retention jobs (services/backup_service.py). It only runs while CyberGuard runs:
    anything due while the server was off is done the next time it starts."""

    last_tick: float | None = None  # when it last woke up; the Admin Panel health check reads it
    instance: "Scheduler | None" = None

    def __init__(self, session_factory) -> None:
        super().__init__(daemon=True, name="report-scheduler")
        self.session_factory = session_factory
        self.stop_event = threading.Event()

    def run(self) -> None:
        import time
        from app.services import backup_service
        Scheduler.instance = self
        while True:
            Scheduler.last_tick = time.time()
            try:
                run_due(self.session_factory)
            except Exception:  # noqa: BLE001 - try again next minute
                logger.exception("Scheduled report failed")
            try:
                backup_service.run_daily(self.session_factory)
            except Exception:  # noqa: BLE001 - try again next minute
                logger.exception("Daily backup or archiving failed")
            if self.stop_event.wait(60):
                return
