"""
Authentication API: /api/auth/...

| Method | Path                       | What it does                          |
|--------|----------------------------|---------------------------------------|
| POST   | /api/auth/register         | Create an account and log in          |
| POST   | /api/auth/login            | Log in with username/email + password |
| POST   | /api/auth/logout           | Log out (delete the login cookie)     |
| GET    | /api/auth/me               | Who am I? (needs login)               |
| POST   | /api/auth/change-password  | Change password (needs login)         |
| GET    | /api/auth/sessions         | My open sessions (devices)            |
| POST   | /api/auth/sessions/end-others | Sign out every other device        |

Every POST here needs the CSRF header (see security/csrf.py).
"""

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import client_ip, get_current_user, get_optional_user
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    MessageOut,
    RegisterRequest,
    UserOut,
)
from app.security.csrf import verify_csrf
from app.security.tokens import create_access_token
from app.services import auth_service, session_service, settings_service
from app.services.audit_service import log_action
from app.services.user_service import to_user_out

router = APIRouter(prefix="/api/auth", tags=["auth"], dependencies=[Depends(verify_csrf)])


def _set_login_cookie(response: Response, user: User, db: Session, request: Request) -> int:
    """Start a session for this browser and put its token in the cookie. Returns the session id."""
    settings = get_settings()
    sid = session_service.start_session(db, user, client_ip(request), request.headers.get("user-agent"))
    session_id = session_service.find(db, sid).id
    db.commit()
    response.set_cookie(
        key=settings.access_cookie_name,
        value=create_access_token(user, sid),
        max_age=settings.access_token_minutes * 60,
        httponly=True,       # JavaScript cannot read it, so an XSS bug cannot steal it
        secure=settings.cookie_secure,  # HTTPS only, when enabled
        samesite="lax",      # not sent on cross-site POSTs (CSRF defence)
        path="/",
    )
    return session_id


def _raise_http(error: auth_service.AuthError) -> None:
    headers = {"Retry-After": str(error.retry_after)} if error.retry_after else None
    raise HTTPException(status_code=error.status_code, detail=error.message, headers=headers)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(data: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    if not settings_service.get(db, "allow_registration"):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "New accounts are switched off. Ask your administrator to create one for you.")
    try:
        user = auth_service.register_user(db, data, client_ip(request))
    except auth_service.AuthError as error:
        _raise_http(error)
    _set_login_cookie(response, user, db, request)
    return to_user_out(user)


@router.post("/login", response_model=UserOut)
def login(data: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        user = auth_service.authenticate(db, data.login, data.password, client_ip(request))
    except auth_service.AuthError as error:
        _raise_http(error)
    if settings_service.get(db, "maintenance_mode") and not user.is_admin:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(settings_service.get(db, "maintenance_message")))
    _set_login_cookie(response, user, db, request)
    return to_user_out(user)


@router.post("/logout", response_model=MessageOut)
def logout(
    request: Request,
    response: Response,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    if user is not None:
        session = db.get(session_service.UserSession, request.state.session_id)
        if session is not None:
            session_service.end(db, session, "logout")
        log_action(db, "auth.logout", actor_id=user.id, ip=client_ip(request))
        db.commit()
    response.delete_cookie(get_settings().access_cookie_name, path="/")
    return MessageOut(message="Logged out.")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return to_user_out(user)


@router.post("/change-password", response_model=MessageOut)
def change_password(
    data: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        user = auth_service.change_password(
            db, user, data.current_password, data.new_password, client_ip(request)
        )
    except auth_service.AuthError as error:
        _raise_http(error)
    # Every older token is now invalid: end all sessions, then give this browser a fresh one
    # so you stay logged in here.
    session_service.end_all(db, user.id, "password_changed")
    _set_login_cookie(response, user, db, request)
    return MessageOut(message="Password changed. Other devices have been logged out.")


@router.get("/sessions")
def my_sessions(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    current = getattr(request.state, "session_id", None)
    return {"idle_minutes": session_service.idle_minutes(db),
            "sessions": [session_service.view(s, current) for s in session_service.active(db, user.id)]}


@router.post("/sessions/end-others", response_model=MessageOut)
def end_other_sessions(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ended = session_service.end_all(db, user.id, "revoked", keep_id=request.state.session_id)
    log_action(db, "auth.sessions.ended_others", actor_id=user.id, ip=client_ip(request),
               details={"ended": ended})
    db.commit()
    return MessageOut(message=f"Signed out {ended} other session{'s' if ended != 1 else ''}.")
