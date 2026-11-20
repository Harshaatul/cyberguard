"""
System endpoints.

GET /api/health        - is the app running and can it reach the database? (public)
GET /api/admin/health  - the same plus user counts, admins only. It exists in Phase 1 to
                         prove that role-based authorization works; the full Admin Panel
                         arrives in Phase 9.
"""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import require_admin
from app.models.user import User

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "app": get_settings().app_name, "database": "ok"}


@router.get("/admin/health")
def admin_health(_admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    total = db.scalar(select(func.count()).select_from(User)) or 0
    admins = db.scalar(select(func.count()).select_from(User).where(User.role == "admin")) or 0
    return {"status": "ok", "users": total, "admins": admins}
