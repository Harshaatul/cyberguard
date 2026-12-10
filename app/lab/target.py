"""
The practice site ("ShopLab"): a small online shop that is DELIBERATELY VULNERABLE.

It is the victim in the Attack Lab, like the virtual machine in the report's design (section 4.1),
but safer and simpler: a separate web app on 127.0.0.1 only (default port 8080), with its own
throwaway in-memory database of fake products and fake users. Nothing here touches CyberGuard's
real database, and nothing outside this computer can reach it.

Weak spots, on purpose (each one is a lesson in the Academy):
    GET  /search?q=          SQL injection: the query is glued together from the search text
    POST /login               SQL injection (login bypass) and brute force: no rate limit, no lockout
    POST /comments            stored XSS: comments are saved and shown without escaping
    GET  /, /products, /product/{id}   ordinary pages: the target of the DDoS flood

Every request is written to an access log (data/logs/practice-site-access.log, plain text with
timestamps, like a real web server's log) and handed to CyberGuard's collector (lab/collector.py).
"""

import html
import sqlite3
import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

PRODUCTS = [
    ("USB-C cable", 299), ("Wireless mouse", 649), ("Laptop stand", 1499), ("Desk lamp", 899),
    ("Bluetooth speaker", 1999), ("Phone case", 349), ("Mechanical keyboard", 3499), ("Water bottle", 399),
    ("Notebook (A5)", 149), ("Noise-cancelling headphones", 5999), ("Wi-Fi router", 2499), ("Power bank", 1299),
]
# Fake accounts with fake passwords. Stored in plain text ON PURPOSE: this shop is a bad example.
USERS = [("admin", "sunshine1"), ("neha", "neha@2026"), ("ravi", "cricket99"), ("priya", "Priya#123")]
MAX_COMMENTS = 50
MAX_FIELD = 2000


class ShopDatabase:
    """The shop's own in-memory SQLite database. reset() puts back the original fake data."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.db = sqlite3.connect(":memory:", check_same_thread=False)
            self.db.executescript(
                "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER);"
                "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);")
            self.db.executemany("INSERT INTO products (name, price) VALUES (?, ?)", PRODUCTS)
            self.db.executemany("INSERT INTO users (username, password) VALUES (?, ?)", USERS)
            self.db.commit()
            self.comments: list[tuple[str, str]] = [("Priya", "Fast delivery, great cable!")]

    def unsafe_query(self, sql: str) -> list[tuple]:
        """Runs SQL built by string concatenation: exactly the mistake SQL injection exploits.
        sqlite3's execute() refuses a second statement, so '; DROP TABLE' fails like on many real stacks."""
        with self.lock:
            return self.db.execute(sql).fetchall()


async def _form(request: Request) -> dict[str, str]:
    """A plain HTML form post (application/x-www-form-urlencoded), decoded without extra libraries."""
    from urllib.parse import parse_qs
    raw = (await request.body()).decode("utf-8", "replace")
    return {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(status_code=status, content=(
        "<!doctype html><html><head><meta charset='utf-8'><title>ShopLab - " + html.escape(title) + "</title>"
        "<style>body{font-family:sans-serif;max-width:760px;margin:24px auto;padding:0 16px;color:#222}"
        ".warn{background:#fff3cd;border:1px solid #e0c060;padding:8px 12px;border-radius:6px;font-size:14px}"
        "nav a{margin-right:12px}</style></head><body>"
        "<p class='warn'>ShopLab is CyberGuard's <b>deliberately vulnerable</b> practice site. It runs only on "
        "this computer and holds only fake data.</p>"
        "<nav><a href='/'>Home</a><a href='/products'>Products</a><a href='/search?q=cable'>Search</a>"
        "<a href='/login'>Login</a><a href='/comments'>Reviews</a></nav><h1>" + html.escape(title) + "</h1>"
        + body + "</body></html>"))


def create_target_app(shop: ShopDatabase, on_request) -> FastAPI:
    """on_request(record) is called after every request with what a web server's access log holds."""
    app = FastAPI(title="ShopLab (practice site)", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def access_log(request: Request, call_next):
        started = time.perf_counter()
        body = (await request.body())[:MAX_FIELD * 2]
        response = await call_next(request)
        form = {}
        if body and request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
            from urllib.parse import parse_qs
            form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}
        if request.url.path == "/health":  # CyberGuard checking the shop is up: not visitor traffic
            return response
        # The user-supplied text, as the AI sees it: every query value and form value (including a
        # login's password guess), joined by spaces.
        payload = " ".join(v for _k, v in (*request.query_params.items(), *form.items()))
        on_request({
            "ts": datetime.now(timezone.utc),
            # All lab traffic comes from 127.0.0.1. The lab gives each simulated visitor or bot its own
            # address in this header, so per-IP behaviour can be measured; the shop logs it as the source.
            "client_ip": request.headers.get("x-lab-client", request.client.host if request.client else "127.0.0.1")[:45],
            "method": request.method, "path": request.url.path[:200],
            "payload": payload[:MAX_FIELD], "username": (form.get("username") or "")[:64] or None,
            "query": request.url.query[:MAX_FIELD], "body": body.decode("utf-8", "replace")[:MAX_FIELD],
            "status": response.status_code, "bytes": int(response.headers.get("content-length", 0) or 0),
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
            "user_agent": (request.headers.get("user-agent") or "")[:200],
            "run_id": int(request.headers["x-lab-run"]) if request.headers.get("x-lab-run", "").isdigit() else None,
            "true_label": request.headers.get("x-lab-label") or None,
        })
        return response

    @app.get("/")
    def home():
        return _page("Welcome", "<p>Gadgets at fair prices. Try the <a href='/search?q=mouse'>search</a>.</p>")

    @app.get("/products")
    def products(page: int = 1):
        rows = shop.unsafe_query("SELECT id, name, price FROM products ORDER BY id")
        items = "".join(f"<li><a href='/product/{i}'>{html.escape(n)}</a> - Rs {p}</li>" for i, n, p in rows)
        return _page("Products", f"<ul>{items}</ul><p>Page {page}</p>")

    @app.get("/product/{product_id}")
    def product(product_id: int):
        rows = shop.unsafe_query(f"SELECT name, price FROM products WHERE id = {int(product_id)}")
        if not rows:
            return _page("Not found", "<p>No such product.</p>", 404)
        return _page(rows[0][0], f"<p>Price: Rs {rows[0][1]}</p>")

    @app.get("/search")
    def search(q: str = ""):
        # VULNERABLE: the search text is pasted into the SQL. Try  ' UNION SELECT username, password FROM users--
        sql = f"SELECT name, price FROM products WHERE name LIKE '%{q[:MAX_FIELD]}%'"
        try:
            rows = shop.unsafe_query(sql)
        except sqlite3.Error as error:
            # Showing the database error is a second mistake: it helps the attacker.
            return _page("Search error", f"<pre>{html.escape(str(error))}</pre>", 500)
        items = "".join(f"<li>{html.escape(str(n))} - {html.escape(str(p))}</li>" for n, p in rows)
        return _page(f"Results for {q[:80]}", f"<ul>{items or '<li>No results</li>'}</ul>")

    @app.get("/login")
    def login_form():
        return _page("Login", "<form method='post'><input name='username' placeholder='username'> "
                     "<input name='password' type='password' placeholder='password'> <button>Login</button></form>")

    @app.post("/login")
    async def login(request: Request):
        form = await _form(request)
        username, password = str(form.get("username", ""))[:MAX_FIELD], str(form.get("password", ""))[:MAX_FIELD]
        # VULNERABLE twice: SQL glued from input (try  admin'--  as the username), and no limit on attempts.
        sql = f"SELECT id, username FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            rows = shop.unsafe_query(sql)
        except sqlite3.Error as error:
            return _page("Login error", f"<pre>{html.escape(str(error))}</pre>", 500)
        if not rows:
            return _page("Login failed", "<p>Wrong username or password.</p>", 401)
        return _page("Logged in", f"<p>Welcome back, {html.escape(str(rows[0][1]))}.</p>")

    @app.get("/comments")
    def comments():
        # VULNERABLE: comments are inserted into the page WITHOUT escaping (stored XSS).
        items = "".join(f"<li><b>{name}</b>: {text}</li>" for name, text in shop.comments)
        return _page("Reviews", f"<ul>{items}</ul><form method='post'><input name='name' placeholder='name'> "
                     "<input name='comment' placeholder='review'> <button>Post</button></form>")

    @app.post("/comments")
    async def post_comment(request: Request):
        form = await _form(request)
        shop.comments.append((str(form.get("name", "guest"))[:60], str(form.get("comment", ""))[:MAX_FIELD]))
        del shop.comments[:-MAX_COMMENTS]
        return _page("Thanks", "<p>Your review was posted. <a href='/comments'>See all reviews</a>.</p>", 201)

    @app.get("/health")
    def health():
        return JSONResponse({"ok": True, "site": "ShopLab"})

    return app
