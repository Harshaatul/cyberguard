"""
Shared test setup (pytest loads this file automatically).

Every test gets:
- a brand-new temporary SQLite database (so tests never touch your real cyberguard.db),
  or, when CG_TEST_DATABASE_URL is set, an emptied MySQL test database
  (e.g. CG_TEST_DATABASE_URL=mysql+pymysql://user:pass@localhost/cyberguard_test),
- a TestClient that talks to the app without starting a real server,
- clean rate-limiter memory.
"""

import os
import secrets

# Settings must exist BEFORE the app is imported.
os.environ.setdefault("SECRET_KEY", secrets.token_urlsafe(48))
os.environ["DATABASE_URL"] = "sqlite://"  # placeholder; each test swaps in its own database
os.environ["CG_DISABLE_SCHEDULER"] = "1"   # scheduled reports are tested by calling run_due() directly
import tempfile  # noqa: E402
os.environ["CG_LOG_FILE"] = os.path.join(tempfile.mkdtemp(prefix="cg-test-logs-"), "cyberguard.log")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.models  # noqa: E402,F401
from app.database import Base, build_engine, get_db  # noqa: E402
from app.academy.content import sync_academy  # noqa: E402
from app.gamification.seed import sync_badges  # noqa: E402
from app.cgos.machines import sync_machines  # noqa: E402
from app.missions.content import sync_missions  # noqa: E402
from app.services.terminal_service import command_rate  # noqa: E402
from app.services.academy_service import sandbox_runs  # noqa: E402
from app.services.mission_service import findings_rate  # noqa: E402
from app.main import app  # noqa: E402
from app.security.rate_limit import ALL_LIMITERS  # noqa: E402
from app.routers.api.ml import analyze_rate  # noqa: E402


TEST_DATABASE_URL = os.environ.get("CG_TEST_DATABASE_URL")


@pytest.fixture(autouse=True)
def _fresh_state(tmp_path, monkeypatch):
    """Each test: its own backup and archive folders, no remembered settings, no request timings."""
    from app.services import metrics, settings_service
    monkeypatch.setenv("CG_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("CG_ARCHIVE_DIR", str(tmp_path / "archive"))
    from app.routers.api.admin import heavy_rate
    settings_service.clear_cache()
    metrics.reset()
    heavy_rate.reset()
    yield
    settings_service.clear_cache()


@pytest.fixture()
def db_session_factory(tmp_path):
    engine = build_engine(TEST_DATABASE_URL or f"sqlite:///{tmp_path / 'test.db'}")
    if TEST_DATABASE_URL:
        Base.metadata.drop_all(engine)  # a real server keeps tables between tests: start empty
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with factory() as db:
        sync_badges(db)  # the server does this at startup; tests do it per database
        sync_academy(db)
        sync_machines(db)
        sync_missions(db)
    yield factory
    engine.dispose()


@pytest.fixture()
def client(db_session_factory):
    def override_get_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    for limiter in (*ALL_LIMITERS, sandbox_runs, command_rate, findings_rate, analyze_rate):
        limiter.reset()
    with TestClient(app) as test_client:
        test_client.get("/login")  # receive the CSRF cookie like a real browser would
        yield test_client
    app.dependency_overrides.clear()


def csrf_headers(client: TestClient) -> dict:
    return {"X-CSRF-Token": client.cookies.get("cg_csrf", "")}


def register(client: TestClient, username="defender_07", email="def@example.com",
             password="Str0ng-pass-phrase"):
    return client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
        headers=csrf_headers(client),
    )


def complete_onboarding(client: TestClient, avatar_key="netrunner"):
    return client.post("/api/onboarding/complete", json={"avatar_key": avatar_key},
                       headers=csrf_headers(client))
