"""
WebSocket /ws/terminal: the live line between the browser terminal and CyberGuard Terminal.

Why a WebSocket? A terminal is a conversation: type a command, get the answer, type the next.
One connection stays open and each command is one small message, so answers arrive instantly
and in order, and the server can also speak first (the welcome text, "your login expired").

Messages (JSON):
    browser -> server   {"type": "exec", "id": 7, "line": "ls -la"}
                        {"type": "complete", "id": 8, "line": "cat /var/lo"}     (Tab key)
    server -> browser   {"type": "ready", ...}  {"type": "result", "id": 7, ...}
                        {"type": "completion", "id": 8, ...}  {"type": "error", "message": ...}

Security
- Same-origin check: the Origin header must match our own Host. Without it, any website you
  visit could open a terminal using your login cookie (Cross-Site WebSocket Hijacking).
  For normal API calls the CSRF token does this job; for WebSockets the Origin check does.
- The login cookie is checked when connecting, and the account again before every message,
  so logging out everywhere, a password change or token expiry ends the session.
- Only small JSON messages are accepted. Commands are rate limited by the terminal service.
"""

import json
import logging
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, WebSocket
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.config import get_settings
from app.database import get_db
from app.dependencies import user_from_token
from app.services import session_service
from app.models.user import User
from app.services import terminal_service
from app.services.terminal_service import TerminalError

logger = logging.getLogger("cyberguard.terminal")
router = APIRouter()

CLOSE_POLICY = 1008         # standard code: "policy violation" (bad origin, bad request)
CLOSE_UNAUTHORISED = 4401   # our own codes (4000-4999 are free for applications)
CLOSE_FORBIDDEN = 4403
MAX_MESSAGE_CHARS = 4096


def same_origin(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    return bool(origin) and urlsplit(origin).netloc == websocket.headers.get("host")


def _current_user(db: Session, user_id: int, token_version: int, sid: str | None) -> User | None:
    db.expire_all()  # read fresh data: the account may have changed since the last message
    user = db.get(User, user_id)
    if user is None or not user.is_active or user.token_version != token_version:
        return None
    # The login session must still be open; typing a command counts as activity.
    if session_service.check(db, sid, user.id) is None:
        return None
    return user


@router.websocket("/ws/terminal")
async def terminal_socket(websocket: WebSocket, db: Session = Depends(get_db)):
    if not same_origin(websocket):
        await websocket.close(code=CLOSE_POLICY)
        return
    token = websocket.cookies.get(get_settings().access_cookie_name)
    user, payload = await run_in_threadpool(user_from_token, db, token)
    if user is None or user.must_change_password:
        await websocket.close(code=CLOSE_UNAUTHORISED)
        return

    step = websocket.query_params.get("step", "")
    await websocket.accept()
    try:
        context, ready = await run_in_threadpool(
            lambda: terminal_service.open_terminal(
                db, user, lesson_slug=websocket.query_params.get("lesson"),
                step_id=int(step) if step.isdigit() else None,
                mission_code=websocket.query_params.get("mission") or None))
    except TerminalError as error:
        await websocket.send_json({"type": "error", "message": error.message, "fatal": True})
        await websocket.close(code=CLOSE_FORBIDDEN if error.status_code == 403 else CLOSE_POLICY)
        return
    await websocket.send_json(ready)

    user_id, token_version, expires = user.id, payload.get("tv"), payload.get("exp", 0)
    sid = payload.get("sid")
    while True:
        message = await websocket.receive()
        if message["type"] == "websocket.disconnect":
            break
        if time.time() > expires:
            await websocket.send_json({"type": "error", "fatal": True,
                                       "message": "Your login has expired. Please log in again."})
            await websocket.close(code=CLOSE_UNAUTHORISED)
            break
        data = _parse(message.get("text"))
        if data is None:
            await websocket.send_json({"type": "error", "message": "Bad message."})
            continue
        user = await run_in_threadpool(_current_user, db, user_id, token_version, sid)
        if user is None:
            await websocket.send_json({"type": "error", "fatal": True, "message": "Please log in again."})
            await websocket.close(code=CLOSE_UNAUTHORISED)
            break
        response = await run_in_threadpool(_handle, db, user, context, data)
        response["id"] = data.get("id")
        await websocket.send_json(response)


def _parse(text: str | None) -> dict | None:
    if not text or len(text) > MAX_MESSAGE_CHARS:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("line", ""), str):
        return None
    return data


def _handle(db: Session, user: User, context, data: dict) -> dict:
    try:
        if data.get("type") == "exec":
            return terminal_service.execute(db, user, context, data.get("line", ""))
        if data.get("type") == "complete":
            return terminal_service.complete(db, user, context, data.get("line", ""))
        if data.get("type") == "ping":
            return {"type": "pong"}
        return {"type": "error", "message": "Unknown message type."}
    except TerminalError as error:
        return {"type": "error", "message": error.message}
    except Exception:  # never let one bad command kill the connection
        db.rollback()
        logger.exception("Terminal command failed")
        return {"type": "error", "message": "CyberGuard Terminal hit an internal error. It has been logged."}
