"""
Authentication API: /api/auth/...

| Method | Path                       | What it does                          |
|--------|----------------------------|---------------------------------------|
| POST   | /api/auth/register         | Create an account and log in          |
| POST   | /api/auth/login            | Log in with username/email + password |
| POST   | /api/auth/logout           | Log out (delete the login cookie)     |
| GET    | /api/auth/me               | Who am I? (needs login)               |
| POST   | /api/auth/change-password  | Change password (needs login)         |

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
from app.services import auth_service
from app.services.audit_service import log_action
from app.services.user_service import to_user_out

router = APIRouter(prefix="/api/auth", tags=["auth"], dependencies=[Depends(verify_csrf)])


def _set_login_cookie(response: Response, user: User) -> None:
    settings = get_settings()
    response.set_cookie(
        key=settings.access_cookie_name,
        value=create_access_token(user),
        max_age=settings.access_token_minutes * 60,
        httponly=True,       # JavaScript cannot read it, so an XSS bug cannot steal it
        secure=settings.cookie_secure,  # HTTPS only, when enabled
        samesite="lax",      # not sent on cross-site POSTs (CSRF defence)
        path="/",
    )


def _raise_http(error: auth_service.AuthError) -> None:
    headers = {"Retry-After": str(error.retry_after)} if error.retry_after else None
    raise HTTPException(status_code=error.status_code, detail=error.message, headers=headers)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(data: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        user = auth_service.register_user(db, data, client_ip(request))
    except auth_service.AuthError as error:
        _raise_http(error)
    _set_login_cookie(response, user)
    return to_user_out(user)


@router.post("/login", response_model=UserOut)
def login(data: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        user = auth_service.authenticate(db, data.login, data.password, client_ip(request))
    except auth_service.AuthError as error:
        _raise_http(error)
    _set_login_cookie(response, user)
    return to_user_out(user)


@router.post("/logout", response_model=MessageOut)
def logout(
    request: Request,
    response: Response,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    if user is not None:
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
    # The old token is now invalid; give this browser a fresh one so you stay logged in here.
    _set_login_cookie(response, user)
    return MessageOut(message="Password changed. Other devices have been logged out.")
