"""
HTML pages.

Pages only render the layout. The data inside them is loaded by JavaScript from the
JSON API, or passed in from the database here. Logged-out visitors are redirected to /login,
and players who have not finished onboarding are sent to /onboarding first.
"""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_optional_user
from app.gamification.avatars import AVATARS
from app.gamification.levels import LEVEL_THRESHOLDS, RANK_TITLES
from app.models.user import User
from app.services import session_service
from app.templating import render

router = APIRouter(include_in_schema=False)


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url=url, status_code=303)


def _to_login(request: Request) -> RedirectResponse:
    """Send a logged-out visitor to /login. If the browser still had a login cookie, the session
    has ended (30 minutes without activity, or signed out elsewhere): say so on the login page."""
    from app.config import get_settings
    had_cookie = bool(request.cookies.get(get_settings().access_cookie_name))
    response = _redirect("/login?expired=1" if had_cookie else "/login")
    if had_cookie:
        response.delete_cookie(get_settings().access_cookie_name, path="/")
    return response


@router.get("/")
def home(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "pages/home.html", user=user, active="home")


@router.get("/onboarding")
def onboarding(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if user.profile.onboarding_done:
        return _redirect("/")
    ranks = list(zip(range(1, len(RANK_TITLES) + 1), RANK_TITLES, LEVEL_THRESHOLDS))
    return render(request, "pages/onboarding.html", user=user, avatars=AVATARS, ranks=ranks)


@router.get("/academy")
def academy(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    return render(request, "academy/paths.html", user=user, active="academy")


@router.get("/academy/course/{slug}")
def course(slug: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    return render(request, "academy/course.html", user=user, active="academy", course_slug=slug)


@router.get("/academy/lesson/{slug}")
def lesson(slug: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    return render(request, "academy/lesson.html", user=user, active="academy", lesson_slug=slug)


@router.get("/academy/self-check/{chapter}")
def self_check(chapter: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    return render(request, "academy/quiz.html", user=user, active="academy", chapter_slug=chapter)


@router.get("/lab/terminal")
def terminal(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "lab/terminal.html", user=user, active="terminal")


@router.get("/missions")
def missions(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "missions/center.html", user=user, active="missions")


@router.get("/missions/{code}")
def mission(code: str, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "missions/mission.html", user=user, active="missions", mission_code=code.upper()[:20])


@router.get("/intel")
def intel(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "intel/intel.html", user=user, active="intel")


@router.get("/lab/attack")
def attack_lab(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "lab/attack.html", user=user, active="simulation")


@router.get("/lab/attack/runs/{run_id}")
def attack_run(run_id: int, request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    return render(request, "lab/run.html", user=user, active="simulation", run_id=run_id)


@router.get("/lab/website")
def website_lab(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "lab/website.html", user=user, active="website")


@router.get("/events")
def security_events(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "events/events.html", user=user, active="events")


@router.get("/reports")
def reports_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.profile.onboarding_done:
        return _redirect("/onboarding")
    return render(request, "reports/reports.html", user=user, active="reports")


@router.get("/admin")
def admin_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return _to_login(request)
    if not user.is_admin:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Administrators only.")
    return render(request, "admin/admin.html", user=user, active="admin")


@router.get("/account")
def account(request: Request, user: User | None = Depends(get_optional_user), db: Session = Depends(get_db)):
    if user is None:
        return _to_login(request)
    return render(request, "pages/account.html", user=user, active="account",
                  idle_minutes=session_service.idle_minutes(db))


@router.get("/login")
def login_page(request: Request, user: User | None = Depends(get_optional_user), db: Session = Depends(get_db)):
    if user is not None:
        return _redirect("/")
    return render(request, "auth/login.html", expired=request.query_params.get("expired") == "1",
                  idle_minutes=session_service.idle_minutes(db))


@router.get("/register")
def register_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return _redirect("/")
    return render(request, "auth/register.html")
