"""
The attack engine (report FR 3.2.2): sends real HTTP requests to the practice site.

Safety, by design:
- The only address it can reach is the practice site on 127.0.0.1 (TARGET_URL below). There is
  no setting, form field or API value that changes the host: "target" means which PAGE of the
  practice site, chosen from a fixed list.
- Intensity, duration and botnet size have hard upper limits (LIMITS).
- Every request carries headers that tell the practice site which run sent it and what it really
  is (ground truth). The site logs them for scoring; the AI never sees them.

Simulated sources: all traffic leaves from this computer, so each simulated visitor or bot gets
an address from a documentation-only range (RFC 5737 / RFC 6598 / RFC 2544), sent in the
X-Lab-Client header and logged by the practice site as the source address.
    attacker   203.0.113.x  (TEST-NET-3)
    botnet     198.18.x.x   (benchmark range)
    customers  100.64.x.x   (shared address space)

State machine (report section 4.5.4): configured -> ready -> running <-> paused -> completed or terminated.
"""

import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from app.lab import payloads

TARGET_HOST = "127.0.0.1"
LIMITS = {"intensity": (1, 200), "duration": (5, 120), "botnet": (10, 1000)}
TARGETS = {  # attack type -> {target key: description}; the first is the default
    "brute_force": {"login": "POST /login: password guessing against one account",
                    "spray": "POST /login: one password against many usernames (password spraying)"},
    "sqli": {"search": "GET /search?q=...: the search box", "login": "POST /login: the username field"},
    "xss": {"comments": "POST /comments: the review form (stored XSS)", "search": "GET /search?q=...: the search box"},
    "ddos": {"pages": "GET /, /products, /product/N: flood the shop's pages"},
    "normal": {"pages": "Ordinary shoppers only: browsing, searching, logging in, posting reviews"},
}
TOOLS = {"brute_force": "Hydra/9.5", "sqli": "sqlmap/1.8.11#stable (https://sqlmap.org)",
         "xss": "python-requests/2.32", "ddos": "Mozilla/5.0 (bot)"}
BROWSERS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0", "Mozilla/5.0 (Linux; Android 14) Chrome/126.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1"]
SHOP_WORDS = ["cable", "mouse", "lamp", "speaker", "keyboard", "bottle", "notebook", "router", "headphones", "case"]
CUSTOMERS = [f"100.64.{i // 250}.{i % 250 + 1}" for i in range(40)]
BACKGROUND_RPS = 2.0


def clamp(name: str, value: int) -> int:
    low, high = LIMITS[name]
    return max(low, min(high, int(value)))


@dataclass
class RunState:
    """Live numbers the API reads while a run is in progress (shared with the engine thread)."""
    run_id: int
    status: str = "ready"
    started: float = 0.0
    active_seconds: float = 0.0
    sent: dict = field(default_factory=lambda: {"attack": 0, "background": 0})
    responses: dict = field(default_factory=dict)
    errors: int = 0
    events: list = field(default_factory=list)   # first notable responses, e.g. a successful brute force


class AttackEngine(threading.Thread):
    def __init__(self, run_id: int, attack_type: str, params: dict, port: int, client=None, on_finish=None):
        super().__init__(daemon=True, name=f"attack-run-{run_id}")
        self.run_id, self.attack_type, self.params = run_id, attack_type, params
        self.base_url = f"http://{TARGET_HOST}:{port}"
        self.client = client                       # tests pass a client that talks to the app directly
        self.on_finish = on_finish
        self.state = RunState(run_id)
        self.pause_event, self.stop_event = threading.Event(), threading.Event()
        seed = params.get("seed", run_id)
        self.rng = random.Random(seed)
        self.library = payloads.library()
        self.items = {k: list(v) for k, v in self.library.items() if k in ("sqli", "xss")}
        for values in self.items.values():
            payloads.picker("order", seed).shuffle(values)
        self.custom = (params.get("custom_payload") or "").strip()
        self.botnet = [f"198.18.{i // 250}.{i % 250 + 1}" for i in range(params.get("botnet", 300))]
        self.attacker_ip = f"203.0.113.{(run_id % 200) + 20}"
        self.count = 0
        self.counter_lock = threading.Lock()

    # ---------------------------------------------------------------- one request of each kind
    def _attack_request(self) -> dict:
        kind, target = self.attack_type, self.params.get("target")
        n = self.count
        self.count += 1
        headers = {"user-agent": TOOLS.get(kind, BROWSERS[0]), "x-lab-client": self.attacker_ip}
        if kind == "brute_force":
            if target == "spray":
                user, password = payloads.USERNAMES[n % len(payloads.USERNAMES)], "Summer2024!"
            else:
                user, password = self.params.get("username", "admin"), payloads.PASSWORDS[n % len(payloads.PASSWORDS)]
            return {"method": "POST", "path": "/login", "data": {"username": user, "password": password}, "headers": headers}
        if kind in ("sqli", "xss"):
            text = self.custom or self.items[kind][n % len(self.items[kind])]
            if target == "login":
                return {"method": "POST", "path": "/login", "data": {"username": text, "password": "x"}, "headers": headers}
            if target == "comments":
                return {"method": "POST", "path": "/comments", "data": {"name": "guest", "comment": text}, "headers": headers}
            return {"method": "GET", "path": "/search", "params": {"q": text}, "headers": headers}
        if kind == "ddos":
            bot = n % len(self.botnet)
            headers["x-lab-client"] = self.botnet[bot]
            # Flood bots hammer one or two heavy pages (like real HTTP floods), not the whole shop.
            path = ("/", "/products", "/search")[(bot + n // len(self.botnet)) % 2 + (bot % 3 == 0)]
            params = {"q": "cable"} if path == "/search" else None
            return {"method": "GET", "path": path, "params": params, "headers": headers}
        return self._normal_request()

    def _normal_request(self) -> dict:
        """An ordinary shopper (background traffic, and the 'normal' run type)."""
        headers = {"user-agent": self.rng.choice(BROWSERS), "x-lab-client": self.rng.choice(CUSTOMERS)}
        roll = self.rng.random()
        if roll < 0.35:
            return {"method": "GET", "path": self.rng.choice(["/", "/products", f"/product/{self.rng.randint(1, 12)}"]),
                    "headers": headers}
        if roll < 0.7:
            query = self.rng.choice([*SHOP_WORDS, "select a size", "O'Brien cable", "usb c", "50% off?"])
            return {"method": "GET", "path": "/search", "params": {"q": query}, "headers": headers}
        if roll < 0.85:
            user = self.rng.choice(["neha", "ravi", "priya"])
            password = {"neha": "neha@2026", "ravi": "cricket99", "priya": "Priya#123"}[user]
            if self.rng.random() < 0.15:
                password = password[:-1]  # a typo: one failed login, as real users do
            return {"method": "POST", "path": "/login", "data": {"username": user, "password": password}, "headers": headers}
        review = self.rng.choice(["Great value!", "Arrived in 2 days, works fine.", "Rock 'n' roll quality :)",
                                  "Not bad -- could be cheaper.", "I <3 this lamp"])
        return {"method": "POST", "path": "/comments", "data": {"name": "Shopper", "comment": review}, "headers": headers}

    # ---------------------------------------------------------------- sending
    def _send(self, http, request: dict, label: str, background: bool) -> None:
        headers = {**request["headers"], "x-lab-run": str(self.run_id), "x-lab-label": label}
        try:
            response = http.request(request["method"], self.base_url + request["path"], params=request.get("params"),
                                    data=request.get("data"), headers=headers, timeout=10)
            code = response.status_code
        except Exception:  # noqa: BLE001 - a dropped request is counted, never fatal
            with self.counter_lock:
                self.state.errors += 1
            return
        key = "background" if background else "attack"
        with self.counter_lock:
            self.state.sent[key] += 1
            self.state.responses[str(code)] = self.state.responses.get(str(code), 0) + 1
        if not background and self.attack_type == "brute_force" and code == 200 and len(self.state.events) < 5:
            self.state.events.append({"at": round(self.state.active_seconds, 1), "event": "login_success",
                                      "text": f"Password found for '{request['data']['username']}' after "
                                              f"{self.state.sent['attack']} attempts"})

    def pause(self) -> None:
        self.pause_event.set()
        self.state.status = "paused"

    def resume(self) -> None:
        self.pause_event.clear()
        self.state.status = "running"

    def stop(self) -> None:
        self.stop_event.set()

    def run(self) -> None:
        import httpx
        intensity = clamp("intensity", self.params.get("intensity", 5))
        duration = clamp("duration", self.params.get("duration", 30))
        background = self.params.get("background", True)
        label = self.attack_type
        owns_client = self.client is None
        http = self.client or httpx.Client()
        self.state.status, self.state.started = "running", time.time()
        owed_attack = owed_background = 0.0
        tick = 0.1
        try:
            with ThreadPoolExecutor(max_workers=8 if intensity > 20 else 2) as pool:
                while not self.stop_event.is_set() and self.state.active_seconds < duration:
                    started_tick = time.time()
                    if self.pause_event.is_set():
                        time.sleep(tick)
                        continue
                    owed_attack += intensity * tick
                    owed_background += (BACKGROUND_RPS * tick) if background and label != "normal" else 0.0
                    jobs = []
                    while owed_attack >= 1:
                        owed_attack -= 1
                        request = self._attack_request()
                        jobs.append(pool.submit(self._send, http, request, label, False))
                    while owed_background >= 1:
                        owed_background -= 1
                        jobs.append(pool.submit(self._send, http, self._normal_request(), "normal", True))
                    for job in jobs:
                        job.result()
                    elapsed = time.time() - started_tick
                    if elapsed < tick:
                        time.sleep(tick - elapsed)
                    self.state.active_seconds += max(tick, time.time() - started_tick)
        except Exception as error:  # noqa: BLE001
            self.state.status = "failed"
            self.state.events.append({"at": round(self.state.active_seconds, 1), "event": "error", "text": str(error)[:200]})
        else:
            self.state.status = "terminated" if self.stop_event.is_set() else "completed"
        finally:
            if owns_client:
                http.close()
            if self.on_finish:
                self.on_finish(self)
