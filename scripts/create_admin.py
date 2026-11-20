"""
Create an administrator account, or promote an existing user to admin.

Run from the project folder (venv active):
    python scripts\\create_admin.py

Why a script and not a "make me admin" button? Admin rights must never be something a
visitor can grant themselves through the website. Only someone with access to the server
(you) can run this script.
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pydantic import ValidationError  # noqa: E402
from sqlalchemy import func, select  # noqa: E402

from app.database import SessionLocal  # noqa: E402
from app.models.user import Role, User  # noqa: E402
from app.schemas.auth import RegisterRequest  # noqa: E402
from app.services.audit_service import log_action  # noqa: E402
from app.services.auth_service import AuthError, register_user  # noqa: E402


def main() -> None:
    print("CyberGuard - create or promote an administrator\n")
    username = input("Username: ").strip()

    with SessionLocal() as db:
        existing = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
        if existing is not None:
            if existing.is_admin:
                print(f"'{existing.username}' is already an admin.")
                return
            existing.role = Role.ADMIN
            existing.token_version += 1  # force a fresh login so the new role takes effect
            log_action(db, "admin.promoted", actor_id=existing.id, target_type="user",
                       target_id=existing.id, details={"via": "create_admin.py"})
            db.commit()
            print(f"'{existing.username}' is now an admin. Log in again to see the Admin Panel.")
            return

        email = input("Email: ").strip()
        password = getpass.getpass("Password (hidden while typing): ")
        try:
            data = RegisterRequest(username=username, email=email, password=password)
            user = register_user(db, data, ip="local-script", role=Role.ADMIN)
        except ValidationError as error:
            for problem in error.errors():
                print("Error:", str(problem["msg"]).removeprefix("Value error, "))
            sys.exit(1)
        except AuthError as error:
            print("Error:", error.message)
            sys.exit(1)
        print(f"Admin '{user.username}' created.")


if __name__ == "__main__":
    main()
