"""
HTML pages.

Pages only render the layout. The data inside them is loaded by JavaScript from the
JSON API, or passed in from the database here. Logged-out visitors are redirected to /login.
"""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from app.dependencies import get_optional_user
from app.models.user import User
from app.navigation import CURRENT_PHASE, NAV_ITEMS
from app.templating import render

router = APIRouter(include_in_schema=False)


def _login_redirect(request: Request) -> RedirectResponse:
    return RedirectResponse(url="/login", status_code=303)


@router.get("/")
def home(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _login_redirect(request)
    modules = [item for item in NAV_ITEMS if not item.admin_only or user.is_admin]
    return render(request, "pages/home.html", user=user, active="home",
                  modules=modules, current_phase=CURRENT_PHASE)


@router.get("/account")
def account(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _login_redirect(request)
    return render(request, "pages/account.html", user=user, active="account")


@router.get("/login")
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return render(request, "auth/login.html")


@router.get("/register")
def register_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return render(request, "auth/register.html")
