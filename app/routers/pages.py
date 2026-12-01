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


@router.get("/academy")
def academy(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    return render(request, "academy/paths.html", user=user, active="academy")


@router.get("/academy/course/{slug}")
def course(slug: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    return render(request, "academy/course.html", user=user, active="academy", course_slug=slug)


@router.get("/academy/lesson/{slug}")
def lesson(slug: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    return render(request, "academy/lesson.html", user=user, active="academy", lesson_slug=slug)


@router.get("/academy/self-check/{chapter}")
def self_check(chapter: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    return render(request, "academy/quiz.html", user=user, active="academy", chapter_slug=chapter)


@router.get("/lab/terminal")
def terminal(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "lab/terminal.html", user=user, active="terminal")


@router.get("/missions")
def missions(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "missions/center.html", user=user, active="missions")


@router.get("/missions/{code}")
def mission(code: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "missions/mission.html", user=user, active="missions", mission_code=code.upper()[:20])


@router.get("/intel")
def intel(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _redirect("/login")
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "intel/intel.html", user=user, active="intel")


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
