"""
A small in-memory rate limiter (sliding window).

Idea: remember the times of recent events for each key (for example "login failures from
IP 10.0.0.5 for user bob"). If there are too many inside the time window, block.

This is exactly the defence against the Brute Force attack you will study in the Academy.

Limitation (good viva point): the memory is lost when the server restarts and is not shared
between several server processes. A large production system would keep it in Redis.
For a single-process project this is correct and needs no extra package.
"""

import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self, max_events: int, window_seconds: int) -> None:
        self.max_events = max_events
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()  # FastAPI may run requests in parallel threads

    def _prune(self, key: str, now: float) -> deque[float]:
        events = self._events[key]
        while events and now - events[0] > self.window_seconds:
            events.popleft()
        return events

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._prune(key, time.monotonic())) >= self.max_events

    def hit(self, key: str) -> None:
        """Record one event for this key."""
        with self._lock:
            now = time.monotonic()
            self._prune(key, now).append(now)

    def retry_after(self, key: str) -> int:
        """Seconds until the oldest event leaves the window."""
        with self._lock:
            events = self._prune(key, time.monotonic())
            if not events:
                return 0
            return max(1, int(self.window_seconds - (time.monotonic() - events[0])))

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)


# Limits used by the auth endpoints.
login_failures_per_account = SlidingWindowLimiter(max_events=5, window_seconds=15 * 60)
login_failures_per_ip = SlidingWindowLimiter(max_events=20, window_seconds=15 * 60)
registrations_per_ip = SlidingWindowLimiter(max_events=10, window_seconds=60 * 60)

ALL_LIMITERS = (login_failures_per_account, login_failures_per_ip, registrations_per_ip)
