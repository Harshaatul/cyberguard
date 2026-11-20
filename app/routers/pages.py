"""
HTML pages.

Pages only render the layout. The data inside them is loaded by JavaScript from the
JSON API, or passed in from the database here. Logged-out visitors are redirected to /login,
and players who have not finished onboarding are sent to /onboarding first.
"""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from app.dependencies import get_optional_user
from app.gamification.avatars import AVATARS
from app.gamification.levels import LEVEL_THRESHOLDS, RANK_TITLES
from app.models.user import User
from app.templating import render

router = APIRouter(include_in_schema=False)


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url=url, status_code=303)


@router.get("/")
def home(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "pages/home.html", user=user, active="home")


@router.get("/onboarding")
def onboarding(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    if user.profile.onboarding_done:
        return _redirect("/")
    ranks = list(zip(range(1, len(RANK_TITLES) + 1), RANK_TITLES, LEVEL_THRESHOLDS))
    return render(request, "pages/onboarding.html", user=user, avatars=AVATARS, ranks=ranks)


@router.get("/account")
def account(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    return render(request, "pages/account.html", user=user, active="account")


@router.get("/login")
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return _redirect("/")
    return render(request, "auth/login.html")


@router.get("/register")
def register_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return _redirect("/")
    return render(request, "auth/register.html")
