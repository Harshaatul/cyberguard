"""
Attack Lab service: starts the practice site, the collector/detector and attack runs, and scores
each run when it ends.

One run at a time: there is one practice site, and two floods at once would make the AI's
results impossible to read. The practice site and the detector start the first time someone
opens the lab, and stay up while CyberGuard runs.
"""

import logging
import threading
import time
from collections import Counter
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.lab import engine as engine_module
from app.lab.collector import Collector
from app.lab.target import ShopDatabase, create_target_app
from app.models.lab import AttackRun, Detection, NetworkData, RunStatus
from app.models.user import User, utcnow
from app.services.audit_service import log_action

logger = logging.getLogger("cyberguard.lab")

ATTACK_NAMES = {"brute_force": "Brute Force", "sqli": "SQL Injection", "xss": "Cross-Site Scripting",
                "ddos": "DDoS", "normal": "Normal traffic only"}


class LabError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


class Lab:
    """Everything that lives while the server runs: the shop, its web server, the collector, the current run."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.session_factory = SessionLocal
        self.client_factory = None        # tests: a function returning an HTTP client for the shop app
        self.shop = ShopDatabase()
        self.collector = Collector()
        from app.services import alert_service
        self.collector.listeners.append(alert_service.on_detections)  # flagged requests become alerts
        self.app = create_target_app(self.shop, self.collector.on_request)
        self.server = None
        self.server_error: str | None = None
        self.worker: threading.Thread | None = None
        self.worker_stop = threading.Event()
        self.engine: engine_module.AttackEngine | None = None

    # ---------------------------------------------------------------- practice site + detector
    @property
    def port(self) -> int:
        return get_settings().lab_target_port

    def ensure_started(self) -> None:
        with self.lock:
            if self.client_factory is None and (self.server is None or not self.server.started):
                self._start_server()
            if self.worker is None or not self.worker.is_alive():
                self.worker_stop.clear()
                self.worker = threading.Thread(target=self._work, daemon=True, name="lab-detector")
                self.worker.start()

    def _start_server(self) -> None:
        import uvicorn
        config = uvicorn.Config(self.app, host=engine_module.TARGET_HOST, port=self.port, log_level="warning",
                                access_log=False, lifespan="off")
        server = uvicorn.Server(config)
        server.install_signal_handlers = lambda: None  # the main server handles Ctrl+C
        thread = threading.Thread(target=server.run, daemon=True, name="practice-site")
        thread.start()
        for _ in range(50):
            if server.started or not thread.is_alive():
                break
            time.sleep(0.1)
        if not server.started:
            self.server_error = (f"The practice site could not start on 127.0.0.1:{self.port}. Another program may be "
                                 "using that port: set LAB_TARGET_PORT in .env to a free port (e.g. 8090) and restart.")
            raise LabError(503, self.server_error)
        self.server, self.server_error = server, None
        logger.info("Practice site running on http://127.0.0.1:%s", self.port)

    def _work(self) -> None:
        while not self.worker_stop.is_set():
            try:
                if not self.collector.process(self.session_factory):
                    time.sleep(0.5)
            except Exception:  # noqa: BLE001 - keep detecting; the error goes to the server log
                logger.exception("Lab detector batch failed")
                time.sleep(1)

    def flush(self, timeout: float = 15.0) -> None:
        """Wait until everything the shop logged has been stored and classified."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self.collector.queue:
                time.sleep(0.6)  # the batch being processed right now
                if not self.collector.queue:
                    return
            time.sleep(0.2)

    def reset_shop(self) -> None:
        self.shop.reset()


lab = Lab()


# -------------------------------------------------------------------- runs

def validate(attack_type: str, params: dict) -> dict:
    if attack_type not in engine_module.TARGETS:
        raise LabError(422, "Unknown attack type.")
    targets = engine_module.TARGETS[attack_type]
    target = params.get("target") or next(iter(targets))
    if target not in targets:
        raise LabError(422, f"'{target}' is not a target for {ATTACK_NAMES[attack_type]}.")
    clean = {
        "target": target,
        "intensity": engine_module.clamp("intensity", params.get("intensity", 5)),
        "duration": engine_module.clamp("duration", params.get("duration", 30)),
        "botnet": engine_module.clamp("botnet", params.get("botnet", 300)),
        "background": bool(params.get("background", True)),
        "custom_payload": (params.get("custom_payload") or "")[:500] if attack_type in ("sqli", "xss") else "",
    }
    return clean


def launch(db: Session, user: User, attack_type: str, params: dict, ip: str) -> AttackRun:
    clean = validate(attack_type, params)
    with lab.lock:
        if lab.engine is not None and lab.engine.is_alive():
            raise LabError(409, "Another simulation is running. Stop it or wait for it to finish.")
    run = AttackRun(user_id=user.id, attack_type=attack_type, params_json=clean, status=RunStatus.CONFIGURED)
    db.add(run)
    db.flush()
    log_action(db, "lab.run.launched", actor_id=user.id, ip=ip, target_type="attack_run", target_id=run.id,
               details={"type": attack_type, **{k: v for k, v in clean.items() if k != "custom_payload"}})
    db.commit()
    try:
        lab.ensure_started()
    except LabError as error:
        run.status, run.error = RunStatus.FAILED, error.message[:300]
        db.commit()
        raise
    run.status = RunStatus.READY
    db.commit()
    client = lab.client_factory() if lab.client_factory else None
    engine = engine_module.AttackEngine(run.id, attack_type, clean, lab.port, client=client, on_finish=_finished)
    with lab.lock:
        lab.engine = engine
    run.status, run.started_at = RunStatus.RUNNING, utcnow()
    db.commit()
    engine.start()
    return run


def control(db: Session, user: User, run_id: int, action: str, ip: str) -> AttackRun:
    run = _own_run(db, user, run_id)
    engine = lab.engine
    if engine is None or engine.run_id != run.id or not engine.is_alive():
        raise LabError(409, "This simulation is not running.")
    if action == "pause":
        engine.pause()
        run.status = RunStatus.PAUSED
    elif action == "resume":
        engine.resume()
        run.status = RunStatus.RUNNING
    elif action == "stop":
        engine.stop()
    else:
        raise LabError(422, "Unknown action.")
    log_action(db, f"lab.run.{action}", actor_id=user.id, ip=ip, target_type="attack_run", target_id=run.id)
    db.commit()
    return run


def _finished(engine: engine_module.AttackEngine) -> None:
    """Called by the engine thread at the end: wait for the detector, then score the run."""
    lab.flush()
    with lab.session_factory() as db:
        run = db.get(AttackRun, engine.run_id)
        if run is None:
            return
        run.status = {"completed": RunStatus.COMPLETED, "terminated": RunStatus.TERMINATED}.get(
            engine.state.status, RunStatus.FAILED)
        run.finished_at = utcnow()
        run.sent = engine.state.sent["attack"] + engine.state.sent["background"]
        run.summary_json = summarize(db, run, engine.state)
        db.commit()


def summarize(db: Session, run: AttackRun, state=None) -> dict:
    """How well the AI did on this run, measured against what the lab really sent."""
    rows = db.execute(select(NetworkData.true_label, Detection.label, NetworkData.ts, Detection.created_at)
                      .join(Detection, Detection.network_data_id == NetworkData.id, isouter=True)
                      .where(NetworkData.run_id == run.id).order_by(NetworkData.ts)).all()
    kind = run.attack_type
    attack = [r for r in rows if r.true_label == kind and kind != "normal"]
    normal = [r for r in rows if r.true_label == "normal"]
    judged = [r for r in rows if r.label is not None]
    first_attack = attack[0].ts if attack else None
    first_hit = next((r.ts for r in attack if r.label == kind), None)
    pairs = Counter((r.true_label or "?", r.label or "not judged") for r in rows)
    return {
        "requests": len(rows), "attack_requests": len(attack), "background_requests": len(normal),
        "judged": len(judged),
        "detection_rate": round(sum(r.label == kind for r in attack) / len(attack), 4) if attack else None,
        "alert_rate": round(sum(r.label not in (None, "normal") for r in attack) / len(attack), 4) if attack else None,
        "false_alarm_rate": round(sum(r.label not in (None, "normal") for r in normal) / len(normal), 4) if normal else None,
        "normal_accuracy": round(sum(r.label == "normal" for r in normal) / len(normal), 4) if normal else None,
        "time_to_detect": round((first_hit - first_attack).total_seconds(), 1) if first_hit and first_attack else None,
        "predicted": dict(Counter(r.label or "not judged" for r in rows)),
        "matrix": [{"actual": a, "predicted": p, "count": c} for (a, p), c in sorted(pairs.items())],
        "responses": dict(state.responses) if state else {},
        "events": list(state.events) if state else [],
        "model_version": db.scalar(select(func.max(Detection.model_version)).where(Detection.run_id == run.id)),
    }


def _own_run(db: Session, user: User, run_id: int) -> AttackRun:
    run = db.get(AttackRun, run_id)
    if run is None or (run.user_id != user.id and not user.is_admin):
        raise LabError(404, "No such simulation.")
    return run


def run_view(db: Session, run: AttackRun) -> dict:
    engine = lab.engine if lab.engine is not None and lab.engine.run_id == run.id else None
    live = None
    if engine is not None and run.status in RunStatus.ACTIVE:
        state = engine.state
        counts = Counter(db.scalars(select(Detection.label).where(Detection.run_id == run.id)).all())
        live = {"status": state.status, "seconds": round(state.active_seconds, 1), "sent": dict(state.sent),
                "responses": dict(state.responses), "errors": state.errors, "events": list(state.events),
                "detections": dict(counts)}
    return {
        "id": run.id, "attack_type": run.attack_type, "name": ATTACK_NAMES[run.attack_type],
        "params": run.params_json, "status": run.status, "created_at": run.created_at.isoformat(),
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "sent": run.sent, "summary": run.summary_json or None, "live": live, "error": run.error,
        "user": run.user.username if run.user else None,
    }


def get_run(db: Session, user: User, run_id: int) -> dict:
    return run_view(db, _own_run(db, user, run_id))


def history(db: Session, user: User, limit: int = 30) -> list[dict]:
    query = select(AttackRun).order_by(AttackRun.id.desc()).limit(limit)
    if not user.is_admin:
        query = query.where(AttackRun.user_id == user.id)
    return [run_view(db, run) for run in db.scalars(query)]


def event_view(row: NetworkData) -> dict:
    d = row.detection
    return {
        "id": row.id, "ts": row.ts.isoformat(), "client_ip": row.client_ip, "method": row.method, "path": row.path,
        "payload": row.payload[:300], "status": row.status, "duration_ms": row.duration_ms,
        "true_label": row.true_label, "context": row.context_json,
        "detection": ({"label": d.label, "confidence": d.confidence, "risk_score": d.risk_score, "risk": d.risk,
                       "anomaly_score": d.anomaly_score, "votes": d.votes_json} if d else None),
    }


def events(db: Session, user: User, run_id: int | None, after_id: int = 0, limit: int = 100,
           newest: bool = False) -> list[dict]:
    """Requests with their detections. run_id=None: traffic not sent by the lab (manual testing)."""
    if run_id is not None:
        _own_run(db, user, run_id)
        query = select(NetworkData).where(NetworkData.run_id == run_id)
    else:
        query = select(NetworkData).where(NetworkData.run_id.is_(None))
    query = query.where(NetworkData.id > after_id)
    query = query.order_by(NetworkData.id.desc() if newest else NetworkData.id).limit(min(limit, 500))
    rows = list(db.scalars(query))
    return [event_view(row) for row in (reversed(rows) if newest else rows)]


def timeline(db: Session, user: User, run_id: int) -> dict:
    """Requests per second during the run, split by what they really were and what the AI said."""
    run = _own_run(db, user, run_id)
    rows = db.execute(select(NetworkData.ts, NetworkData.true_label, Detection.label)
                      .join(Detection, Detection.network_data_id == NetworkData.id, isouter=True)
                      .where(NetworkData.run_id == run.id).order_by(NetworkData.ts)).all()
    if not rows:
        return {"start": None, "seconds": []}
    start = rows[0].ts
    buckets: dict[int, dict] = {}
    for ts, truth, predicted in rows:
        second = int((ts - start).total_seconds())
        bucket = buckets.setdefault(second, {"second": second, "actual": Counter(), "predicted": Counter()})
        bucket["actual"][truth or "?"] += 1
        bucket["predicted"][predicted or "not judged"] += 1
    last = max(buckets)
    seconds = [{"second": s, "actual": dict(buckets[s]["actual"]) if s in buckets else {},
                "predicted": dict(buckets[s]["predicted"]) if s in buckets else {}} for s in range(last + 1)]
    return {"start": start.isoformat(), "seconds": seconds}


def status(db: Session) -> dict:
    from app.lab import payloads
    from app.services import ml_service
    version = ml_service.active_version(db)
    engine = lab.engine
    return {
        "target": {"url": f"http://127.0.0.1:{lab.port}", "running": bool(lab.server and lab.server.started) or bool(lab.client_factory),
                   "error": lab.server_error},
        "detector": {**lab.collector.stats, "model_ready": version is not None},
        "busy_run": engine.run_id if engine is not None and engine.is_alive() else None,
        "targets": engine_module.TARGETS, "limits": engine_module.LIMITS, "attack_names": ATTACK_NAMES,
        "payload_source": payloads.library()["source"],
        "access_log": "data/logs/practice-site-access.log",
    }


def stale_cleanup(db: Session) -> None:
    """At startup: runs left 'running' by a stopped server are marked terminated."""
    for run in db.scalars(select(AttackRun).where(AttackRun.status.in_(RunStatus.ACTIVE))):
        run.status, run.finished_at = RunStatus.TERMINATED, run.finished_at or utcnow()
        run.error = "The server stopped during this simulation."
    db.commit()


def since(minutes: int) -> object:
    return utcnow() - timedelta(minutes=minutes)
