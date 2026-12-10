"""
Performance monitoring (report FR 3.2.8): how fast CyberGuard answers, measured on itself.

RequestMetricsMiddleware times every request and keeps the last 5,000 in memory (nothing is
written to disk, and the numbers start again when the server restarts). The Admin Panel turns
them into requests per minute, typical and slow response times, errors and the slowest pages.

Percentiles in one sentence: the 95th percentile (p95) is the time that 95 out of 100 requests
beat, so it shows what the slowest users experience better than an average does.
"""

import threading
import time
from collections import deque
from dataclasses import dataclass

STARTED_AT = time.time()
_KEEP = 5000


@dataclass(frozen=True)
class Sample:
    at: float          # when it finished (seconds since 1970)
    route: str         # the route pattern, e.g. /api/lab/runs/{run_id}, so ids do not split the stats
    method: str
    status: int
    ms: float


_samples: deque[Sample] = deque(maxlen=_KEEP)
_lock = threading.Lock()


class RequestMetricsMiddleware:
    """A plain ASGI middleware: it wraps the app and notes how long each HTTP request took."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"].startswith("/static/"):
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        status = {"code": 500}

        async def remember_status(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, remember_status)
        finally:
            route = scope.get("route")
            pattern = getattr(route, "path", None) or "(no route)"
            sample = Sample(time.time(), pattern, scope.get("method", "GET"), status["code"],
                            (time.perf_counter() - start) * 1000)
            with _lock:
                _samples.append(sample)


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(p / 100 * (len(ordered) - 1))))
    return round(ordered[index], 1)


def summary(window_seconds: int = 900) -> dict:
    """Numbers for the last `window_seconds` (15 minutes by default)."""
    now = time.time()
    with _lock:
        recent = [s for s in _samples if now - s.at <= window_seconds]
    times = [s.ms for s in recent]
    by_route: dict[str, list[Sample]] = {}
    for sample in recent:
        by_route.setdefault(f"{sample.method} {sample.route}", []).append(sample)
    slowest = sorted(
        ({"route": route, "count": len(items), "p95_ms": _percentile([i.ms for i in items], 95),
          "errors": sum(1 for i in items if i.status >= 500)} for route, items in by_route.items()),
        key=lambda item: item["p95_ms"], reverse=True)[:8]
    minutes = []  # requests in each of the last 15 minutes, oldest first, for a small chart
    for back in range(14, -1, -1):
        start, end = now - (back + 1) * 60, now - back * 60
        bucket = [s for s in recent if start < s.at <= end]
        minutes.append({"minutes_ago": back, "requests": len(bucket),
                        "p95_ms": _percentile([s.ms for s in bucket], 95)})
    span_minutes = max(1.0, min(window_seconds, now - STARTED_AT) / 60)
    return {
        "window_minutes": window_seconds // 60,
        "requests": len(recent),
        "per_minute": round(len(recent) / span_minutes, 1),
        "p50_ms": _percentile(times, 50),
        "p95_ms": _percentile(times, 95),
        "p99_ms": _percentile(times, 99),
        "server_errors": sum(1 for s in recent if s.status >= 500),
        "client_errors": sum(1 for s in recent if 400 <= s.status < 500),
        "slowest": slowest,
        "minutes": minutes,
        "uptime_seconds": int(now - STARTED_AT),
    }


def reset() -> None:
    with _lock:
        _samples.clear()
