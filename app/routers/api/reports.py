"""
Reports API (report FR 3.2.7).

| Method | Path                                   | What it does                                        |
|--------|----------------------------------------|-----------------------------------------------------|
| GET    | /api/reports                           | Your reports (admins: everyone's), newest first     |
| POST   | /api/reports                           | Generate: kind daily/weekly/monthly/custom, start, end, scope |
| GET    | /api/reports/{id}                      | The report's numbers (JSON)                          |
| GET    | /api/reports/{id}/download.html/.csv/.pdf | Download it                                       |
| GET    | /api/reports/schedules                 | Your report schedules                               |
| POST   | /api/reports/schedules                 | Schedule: kind daily/weekly/monthly, hour, scope    |
| POST   | /api/reports/schedules/{id}/cancel     | Stop a schedule                                     |
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import client_ip, get_current_user
from app.models.reports import Report, ReportSchedule
from app.models.user import User
from app.security.csrf import verify_csrf
from app.security.rate_limit import SlidingWindowLimiter
from app.services import report_service
from app.services.audit_service import log_action

router = APIRouter(prefix="/api/reports", tags=["reports"], dependencies=[Depends(verify_csrf)])
generate_rate = SlidingWindowLimiter(max_events=10, window_seconds=60)


class GenerateRequest(BaseModel):
    kind: str = Field(max_length=10)
    start: datetime | None = None
    end: datetime | None = None
    scope: str = Field(default="own", pattern="^(own|all)$")


class ScheduleRequest(BaseModel):
    kind: str = Field(max_length=10)
    hour: int = Field(default=9, ge=0, le=23)
    scope: str = Field(default="own", pattern="^(own|all)$")


def _http(error: report_service.ReportError):
    raise HTTPException(error.status, error.message)


@router.get("")
def list_reports(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    query = select(Report).order_by(Report.id.desc()).limit(50)
    if not user.is_admin:
        query = query.where(Report.owner_id == user.id)
    return [report_service.report_view(r) for r in db.scalars(query)]


@router.post("", status_code=201)
def generate(data: GenerateRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if generate_rate.is_blocked(str(user.id)):
        raise HTTPException(429, "Too many reports in a minute. Try again shortly.")
    generate_rate.hit(str(user.id))
    try:
        report = report_service.generate(db, user, data.kind, data.start, data.end, data.scope)
    except report_service.ReportError as error:
        _http(error)
    return report_service.report_view(report)


@router.get("/schedules")
def schedules(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(ReportSchedule).where(ReportSchedule.owner_id == user.id, ReportSchedule.active.is_(True))
                      .order_by(ReportSchedule.id))
    return [{"id": s.id, "kind": s.kind, "hour": s.hour, "scope": s.scope, "next_run_at": s.next_run_at.isoformat(),
             "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None} for s in rows]


@router.post("/schedules", status_code=201)
def create_schedule(data: ScheduleRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        schedule = report_service.create_schedule(db, user, data.kind, data.hour, data.scope)
    except report_service.ReportError as error:
        _http(error)
    return {"id": schedule.id, "next_run_at": schedule.next_run_at.isoformat()}


@router.post("/schedules/{schedule_id}/cancel")
def cancel_schedule(schedule_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None or schedule.owner_id != user.id:
        raise HTTPException(404, "No such schedule.")
    schedule.active = False
    log_action(db, "report.schedule.cancelled", actor_id=user.id, details={"schedule": schedule_id})
    db.commit()
    return {"message": "Schedule stopped."}


@router.get("/{report_id}")
def get_report(report_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        report = report_service.get_report(db, user, report_id)
    except report_service.ReportError as error:
        _http(error)
    return {**report_service.report_view(report), "content": report.content_json}


@router.get("/{report_id}/download.{fmt}")
def download(report_id: int, fmt: str, request: Request, user: User = Depends(get_current_user),
             db: Session = Depends(get_db)):
    if fmt not in ("html", "csv", "pdf"):
        raise HTTPException(404, "Formats: html, csv, pdf.")
    try:
        report = report_service.get_report(db, user, report_id)
    except report_service.ReportError as error:
        _http(error)
    log_action(db, "report.downloaded", actor_id=user.id, ip=client_ip(request), target_type="report",
               target_id=report.id, details={"format": fmt})
    db.commit()
    name = f"cyberguard-report-{report.id}.{fmt}"
    if fmt == "html":
        return Response(report_service.to_html(report), media_type="text/html; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})
    if fmt == "csv":
        return Response(report_service.to_csv(report), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})
    return Response(report_service.to_pdf(report), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
