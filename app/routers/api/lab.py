"""
Attack Lab API (report FR 3.2.2 Attack Simulation and FR 3.2.3 Data Collection).

| Method | Path                                   | What it does                                           |
|--------|----------------------------------------|--------------------------------------------------------|
| GET    | /api/lab/status                        | Practice site, detector, limits, targets, busy run     |
| GET    | /api/lab/runs                          | Attack history (yours; admins see everyone's)          |
| POST   | /api/lab/runs                          | Launch: type, target, intensity, duration, payload ... |
| GET    | /api/lab/runs/{id}                     | One run: live progress, or its summary when finished   |
| POST   | /api/lab/runs/{id}/pause, /resume, /stop | Control a running simulation                         |
| GET    | /api/lab/runs/{id}/events?after_id=    | Requests and the AI's verdicts (live feed, playback)   |
| GET    | /api/lab/runs/{id}/timeline            | Requests per second, actual vs predicted               |
| GET    | /api/lab/runs/{id}/export.csv/.json/.pcap | Download the collected data                         |
| GET    | /api/lab/manual?after_id=              | Your own requests to the practice site (manual testing) |
| POST   | /api/lab/shop/reset                    | Put the practice site's fake data back                 |
"""

import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import client_ip, get_current_user
from app.models.lab import NetworkData
from app.models.user import User
from app.security.csrf import verify_csrf
from app.security.rate_limit import SlidingWindowLimiter
from app.services import lab_service
from app.services.audit_service import log_action

router = APIRouter(prefix="/api/lab", tags=["lab"], dependencies=[Depends(verify_csrf)])
launch_rate = SlidingWindowLimiter(max_events=6, window_seconds=60)


class LaunchRequest(BaseModel):
    attack_type: str = Field(max_length=20)
    target: str | None = Field(default=None, max_length=20)
    intensity: int = Field(default=5, ge=1, le=200)
    duration: int = Field(default=30, ge=5, le=120)
    botnet: int = Field(default=300, ge=10, le=1000)
    background: bool = True
    custom_payload: str = Field(default="", max_length=500)


def _http(error: lab_service.LabError):
    raise HTTPException(error.status, error.message)


@router.get("/status")
def status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        lab_service.lab.ensure_started()  # opening the lab starts the practice site and the detector
    except lab_service.LabError:
        pass  # status() reports the reason
    return lab_service.status(db)


@router.get("/runs")
def runs(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return lab_service.history(db, user)


@router.post("/runs", status_code=201)
def launch(data: LaunchRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    key = str(user.id)
    if launch_rate.is_blocked(key):
        raise HTTPException(429, f"Too many launches. Try again in {launch_rate.retry_after(key)} s.")
    launch_rate.hit(key)
    try:
        run = lab_service.launch(db, user, data.attack_type, data.model_dump(exclude={"attack_type"}), client_ip(request))
    except lab_service.LabError as error:
        _http(error)
    return lab_service.run_view(db, run)


@router.get("/runs/{run_id}")
def get_run(run_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return lab_service.get_run(db, user, run_id)
    except lab_service.LabError as error:
        _http(error)


@router.post("/runs/{run_id}/{action}")
def control(run_id: int, action: str, request: Request, user: User = Depends(get_current_user),
            db: Session = Depends(get_db)):
    if action not in ("pause", "resume", "stop"):
        raise HTTPException(404, "Unknown action.")
    try:
        run = lab_service.control(db, user, run_id, action, client_ip(request))
    except lab_service.LabError as error:
        _http(error)
    return lab_service.run_view(db, run)


@router.get("/runs/{run_id}/events")
def run_events(run_id: int, after_id: int = 0, limit: int = 100, newest: bool = False,
               user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return lab_service.events(db, user, run_id, after_id, limit, newest)
    except lab_service.LabError as error:
        _http(error)


@router.get("/runs/{run_id}/timeline")
def run_timeline(run_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return lab_service.timeline(db, user, run_id)
    except lab_service.LabError as error:
        _http(error)


@router.get("/runs/{run_id}/export.{fmt}")
def export(run_id: int, fmt: str, request: Request, user: User = Depends(get_current_user),
           db: Session = Depends(get_db)):
    if fmt not in ("csv", "json", "pcap"):
        raise HTTPException(404, "Formats: csv, json, pcap.")
    try:
        lab_service.get_run(db, user, run_id)
    except lab_service.LabError as error:
        _http(error)
    rows = list(db.scalars(select(NetworkData).where(NetworkData.run_id == run_id).order_by(NetworkData.ts)))
    log_action(db, "lab.run.exported", actor_id=user.id, ip=client_ip(request), target_type="attack_run",
               target_id=run_id, details={"format": fmt, "rows": len(rows)})
    db.commit()
    name = f"cyberguard-run-{run_id}"
    if fmt == "pcap":
        from app.lab.pcap import build
        return Response(build(rows, lab_service.lab.port), media_type="application/vnd.tcpdump.pcap",
                        headers={"Content-Disposition": f'attachment; filename="{name}.pcap"'})
    records = [{**lab_service.event_view(row), "query": row.query, "body": row.body, "user_agent": row.user_agent,
                "bytes": row.bytes} for row in rows]
    if fmt == "json":
        return Response(json.dumps(records, indent=1), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["id", "time", "client_ip", "method", "path", "query", "body", "status", "bytes", "duration_ms",
                     "true_label", "predicted", "confidence", "risk_score", "risk", "anomaly_score"])
    for r in records:
        d = r["detection"] or {}
        writer.writerow([r["id"], r["ts"], r["client_ip"], r["method"], r["path"], r["query"], r["body"], r["status"],
                         r["bytes"], r["duration_ms"], r["true_label"], d.get("label"), d.get("confidence"),
                         d.get("risk_score"), d.get("risk"), d.get("anomaly_score")])
    return Response(out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


@router.get("/manual")
def manual(after_id: int = 0, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Requests to the practice site that the lab did not send: you testing it by hand in a browser."""
    return lab_service.events(db, user, None, after_id, limit=50, newest=after_id == 0)


@router.post("/shop/reset")
def reset_shop(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    lab_service.lab.reset_shop()
    log_action(db, "lab.shop.reset", actor_id=user.id, ip=client_ip(request))
    db.commit()
    return {"message": "The practice site's products, accounts and reviews are back to the original fake data."}
