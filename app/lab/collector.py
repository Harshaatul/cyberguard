"""
Data collection and live detection (report FR 3.2.3 and 3.2.4, data-flow processes P3 to P6).

    practice site ──(every request)──> Collector.on_request()
        1. writes a line to the plain-text access log (data/logs/practice-site-access.log)
        2. queues the record
    LabWorker thread, twice a second ──> Collector.process()
        3. validates and stores each record in `network_data`
        4. measures its behaviour context with sliding windows, exactly as the AI was trained:
               this IP, last 60 s:   requests per second, failed logins, usernames tried,
                                     pages requested, share of errors
               whole site, last 10 s: requests per second, different IPs, requests per IP
        5. runs the active AI model on the whole batch (ensemble + autoencoder)
        6. stores a `detections` row per request and tells listeners (the alert service)

The model never sees `true_label`: that is the lab's own record of what it sent, used only to
score the model afterwards.
"""

import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import BASE_DIR

LOG_DIR = BASE_DIR / "data" / "logs"
ACCESS_LOG = LOG_DIR / "practice-site-access.log"
SOURCE_WINDOW = 60.0
SITE_WINDOW = 10.0
MAX_BATCH = 2000


class Windows:
    """Sliding windows over the last 60 s (per IP) and 10 s (whole site), updated as each request
    arrives, so measuring one request costs almost nothing even during a flood."""

    def __init__(self) -> None:
        from collections import Counter
        self.per_ip: dict[str, deque] = {}
        self.site: deque = deque()
        self.site_ips: Counter = Counter()

    def add(self, record: dict) -> None:
        """Add a request (requests must arrive in time order) and drop everything too old."""
        now, ip = record["ts"], record["client_ip"]
        mine = self.per_ip.setdefault(ip, deque())
        mine.append(record)
        cutoff = now - timedelta(seconds=SOURCE_WINDOW)
        while mine and mine[0]["ts"] < cutoff:
            mine.popleft()
        self.site.append(record)
        self.site_ips[ip] += 1
        site_cutoff = now - timedelta(seconds=SITE_WINDOW)
        while self.site and self.site[0]["ts"] <= site_cutoff:
            old = self.site.popleft()
            self.site_ips[old["client_ip"]] -= 1
            if not self.site_ips[old["client_ip"]]:
                del self.site_ips[old["client_ip"]]
        if len(self.per_ip) > 5000:  # forget IPs that have gone quiet
            for key in [k for k, q in self.per_ip.items() if not q or q[-1]["ts"] < cutoff]:
                del self.per_ip[key]

    def context(self, record: dict) -> dict:
        """Behaviour around `record` (call right after add(record))."""
        mine = self.per_ip.get(record["client_ip"], deque())
        span = (record["ts"] - mine[0]["ts"]).total_seconds() if mine else 0.0
        logins = [e for e in mine if e["method"] == "POST" and e["path"] == "/login"]
        return {
            "source": {
                # Rate over the time this IP has been active, at least 10 s, at most the 60-s window.
                "rps": round(len(mine) / min(SOURCE_WINDOW, max(SITE_WINDOW, span)), 3),
                "failed_logins": sum(1 for e in logins if e["status"] == 401),
                "distinct_usernames": len({e["username"] for e in logins if e.get("username")}),
                "distinct_endpoints": len({e["path"] for e in mine}),
                "error_share": round(sum(1 for e in mine if e["status"] >= 400) / max(1, len(mine)), 3),
            },
            "target": {
                "rps": round(len(self.site) / SITE_WINDOW, 2),
                "distinct_ips": len(self.site_ips),
                "avg_per_ip": round(len(self.site) / max(1, len(self.site_ips)), 2),
            },
        }


class Collector:
    def __init__(self, log_path: Path = ACCESS_LOG) -> None:
        self.lock = threading.Lock()
        self.queue: deque = deque()
        self.windows = Windows()
        self.log_path = log_path
        self.listeners: list = []      # called with (db, [(NetworkData, Detection), ...]) after each batch
        self.stats = {"collected": 0, "detected": 0, "last_batch_ms": 0.0, "model_version": None}

    # ---------------------------------------------------------------- from the practice site
    def on_request(self, record: dict) -> None:
        with self.lock:
            self.queue.append(record)
        self._write_log(record)

    def _write_log(self, r: dict) -> None:
        """Apache-style access log line: a plain-text, timestamped record (report 3.3.4)."""
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            stamp = r["ts"].strftime("%d/%b/%Y:%H:%M:%S +0000")
            text = r["payload"].replace('"', "%22").replace("\n", " ")[:300]
            line = (f'{r["client_ip"]} - - [{stamp}] "{r["method"]} {r["path"]} HTTP/1.1" {r["status"]} {r["bytes"]} '
                    f'"{text}" "{(r["user_agent"] or "-").replace(chr(34), "")}" {r["duration_ms"]}ms\n')
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
        except OSError:
            pass  # a full disk must not stop the lab; the database copy is the primary record

    # ---------------------------------------------------------------- worker side
    def drain(self) -> list[dict]:
        with self.lock:
            batch = [self.queue.popleft() for _ in range(min(len(self.queue), MAX_BATCH))]
        return sorted(batch, key=lambda r: r["ts"])

    def process(self, session_factory) -> int:
        """Store, measure and classify everything collected since the last call. Returns how many."""
        from app.ml.predict import predict_many
        from app.models.lab import Detection, NetworkData
        from app.services import ml_service

        batch = self.drain()
        if not batch:
            return 0
        started = time.perf_counter()
        observations = []
        for record in batch:
            self.windows.add(record)
            record["context"] = self.windows.context(record)
            observations.append({"payload": record["payload"], **record["context"]})
        # 1. Judge first, with no database write open: the AI can take a second on a big batch, and
        #    holding SQLite's write lock that long would make the website's own requests wait.
        with session_factory() as db:
            version, bundle = ml_service.active_bundle(db)
            version_number = version.version if version else None
        results = predict_many(bundle, observations) if bundle is not None else []
        # 2. Then store requests and verdicts in one short transaction.
        with session_factory() as db:
            rows = [NetworkData(
                run_id=r["run_id"], ts=r["ts"], client_ip=r["client_ip"], method=r["method"], path=r["path"],
                payload=r["payload"], query=r.get("query", ""), body=r.get("body", ""), username=r["username"],
                status=r["status"], bytes=r["bytes"], duration_ms=r["duration_ms"], user_agent=r["user_agent"],
                true_label=r["true_label"], context_json=r["context"], processed=bool(results)) for r in batch]
            db.add_all(rows)
            db.flush()
            pairs = []
            for row, result in zip(rows, results):
                detection = Detection(
                    network_data_id=row.id, run_id=row.run_id, label=result["label"],
                    confidence=result["confidence"], risk_score=result["risk_score"], risk=result["risk"],
                    anomaly_score=(result["anomaly"] or {}).get("score"), model_version=version_number,
                    votes_json={k: v["label"] for k, v in result["votes"].items()})
                db.add(detection)
                pairs.append((row, detection))
            db.flush()
            if results:
                self.stats["model_version"] = version_number
            for listener in self.listeners:
                listener(db, pairs)
            db.commit()
        self.stats["collected"] += len(batch)
        self.stats["detected"] += len(pairs)
        self.stats["last_batch_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return len(batch)


def utc(ts: datetime) -> datetime:
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
