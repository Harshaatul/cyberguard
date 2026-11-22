"""
CyberGuard command-line tools for the person running the server.

    python -m app.cli create-admin            create a new administrator (asks for the details)
    python -m app.cli promote USERNAME        make an existing account an administrator
    python -m app.cli demote USERNAME         turn an administrator back into a trainee
    python -m app.cli list-admins             show every administrator

Why here and not on the website? Nobody can make themselves an administrator through a web
page: you need access to the server's own command line. That is the safest place for it.

What an administrator can do (see academy_service.has_full_access):
- open every learning path, course, lesson and step without unlocking them first
- jump between lesson stages and press Next without doing the task (handy for presenting)
- later phases add the Admin Panel (Phase 9)
"""

import argparse
import getpass
import sys

from pydantic import ValidationError
from sqlalchemy import func, select

from app.database import SessionLocal
from app.models.user import Role, User
from app.schemas.auth import RegisterRequest
from app.services.audit_service import log_action
from app.services.auth_service import AuthError, register_user


def _find(db, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.lower()))


def create_admin(username: str | None, email: str | None) -> int:
    username = username or input("Admin username: ").strip()
    email = email or input("Admin email: ").strip()
    password = getpass.getpass("Password (typing is hidden): ")
    if getpass.getpass("Type the password again: ") != password:
        print("[X] The two passwords are different. Nothing was created.")
        return 1
    try:
        data = RegisterRequest(username=username, email=email, password=password)
    except ValidationError as error:
        print("[X] " + "; ".join(e["msg"].removeprefix("Value error, ") for e in error.errors()))
        return 1
    with SessionLocal() as db:
        try:
            user = register_user(db, data, ip="command-line", role=Role.ADMIN)
        except AuthError as error:
            print(f"[X] {error.message}")
            return 1
        log_action(db, "admin.created", actor_id=user.id, ip="command-line", target_type="user", target_id=user.id)
        db.commit()
    print(f"[OK] Administrator '{username}' created. Log in at http://127.0.0.1:8000/login")
    return 0


def set_role(username: str, role: str) -> int:
    with SessionLocal() as db:
        user = _find(db, username)
        if user is None:
            print(f"[X] No account called '{username}'.")
            return 1
        if user.role == role:
            print(f"[OK] '{user.username}' is already {role}.")
            return 0
        user.role = role
        user.token_version += 1  # log the account out everywhere, so the new role applies at once
        log_action(db, "admin.promoted" if role == Role.ADMIN else "admin.demoted", ip="command-line",
                   target_type="user", target_id=user.id)
        db.commit()
    print(f"[OK] '{username}' is now {role}. They must log in again.")
    return 0


def list_admins() -> int:
    with SessionLocal() as db:
        admins = list(db.scalars(select(User).where(User.role == Role.ADMIN).order_by(User.username)))
    if not admins:
        print("No administrators yet. Create one with:  python -m app.cli create-admin")
    for user in admins:
        print(f"  {user.username:<20} {user.email}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="CyberGuard server tools")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-admin", help="create a new administrator account")
    create.add_argument("--username")
    create.add_argument("--email")
    commands.add_parser("promote", help="make an existing account an administrator").add_argument("username")
    commands.add_parser("demote", help="turn an administrator back into a trainee").add_argument("username")
    commands.add_parser("list-admins", help="show every administrator")
    args = parser.parse_args(argv)

    if args.command == "create-admin":
        return create_admin(args.username, args.email)
    if args.command == "promote":
        return set_role(args.username, Role.ADMIN)
    if args.command == "demote":
        return set_role(args.username, Role.TRAINEE)
    return list_admins()


if __name__ == "__main__":
    sys.exit(main())
