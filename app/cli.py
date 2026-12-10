"""
CyberGuard command-line tools for the person running the server.

    python -m app.cli create-admin            create a new administrator (asks for the details)
    python -m app.cli promote USERNAME        make an existing account an administrator
    python -m app.cli demote USERNAME         turn an administrator back into a trainee
    python -m app.cli list-admins             show every administrator
    python -m app.cli reset-password USERNAME give a user a temporary password (they must change it)

Machine learning (Phase 5; train-model.bat runs the first three in order):
    python -m app.cli ml-build                download the public data, build the dataset
    python -m app.cli ml-approve [--yes]      review the dataset (sources, licences, hashes) and approve it
    python -m app.cli ml-train [--activate]   train, evaluate and save a new model version
    python -m app.cli ml-list                 every model version and its scores
    python -m app.cli ml-activate N           make version N the model the website uses

Database (report section 3.5.1, MySQL):
    python -m app.cli mysql-setup             create the MySQL database + user, switch .env, copy data
    python -m app.cli db-info                 which database is in use, with row counts
    python -m app.cli db-copy FROM_URL TO_URL copy every row between two databases

Why here and not on the website? Nobody can make themselves an administrator through a web
page: you need access to the server's own command line. That is the safest place for it.

What an administrator can do (see academy_service.has_full_access):
- open every learning path, course, lesson and step without unlocking them first
- jump between lesson stages and press Next without doing the task (handy for presenting)
- later phases add the Admin Panel (Phase 9)
"""

import argparse
import getpass
import re
import sys

from pydantic import ValidationError
from sqlalchemy import func, select

from app.database import SessionLocal
from app.models.user import Role, User
from app.schemas.auth import RegisterRequest
from app.services.audit_service import log_action
from app.services import session_service
from app.services.auth_service import AuthError, register_user, reset_password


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
        session_service.end_all(db, user.id, "role_changed")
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


def reset_user_password(username: str) -> int:
    with SessionLocal() as db:
        user = _find(db, username)
        if user is None:
            print(f"[X] No account called '{username}'.")
            return 1
        password = reset_password(db, user, actor=None, ip="command-line")
    print(f"[OK] Temporary password for '{user.username}':  {password}")
    print("     Give it to them in person. They must choose a new password when they sign in,")
    print("     and they have been signed out everywhere.")
    return 0


def migrate(url: str) -> None:
    """Create or upgrade the tables in the database at `url` (same as 'alembic upgrade head')."""
    from alembic import command
    from alembic.config import Config

    from app.config import BASE_DIR
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BASE_DIR / "migrations"))
    config.attributes["database_url"] = url
    command.upgrade(config, "head")


def mysql_setup(host: str, port: int, root_user: str, copy: str) -> int:
    import os

    from app import db_tools
    from app.config import get_settings

    current = get_settings().database_url
    if current.startswith("mysql"):
        print("[i] .env already points at MySQL. Running this again gives the CyberGuard MySQL")
        print("    user a new password and updates .env.")
    print(f"MySQL server: {host}:{port}. Sign in as a MySQL administrator (usually 'root').")
    root_password = os.environ.get("CG_MYSQL_ROOT_PASSWORD") or getpass.getpass(f"Password for MySQL user '{root_user}': ")
    try:
        password = db_tools.create_mysql_database(root_user, root_password, host, port)
        url = db_tools.mysql_url(password, host, port)
        print(f"[OK] Database '{db_tools.DB_NAME}' and user '{db_tools.DB_USER}' ready "
              f"({db_tools.check_connection(url)}).")
        print("[..] Creating tables...")
        migrate(url)
        print("[OK] Tables created.")
        if current.startswith("sqlite") and copy != "no":
            users = db_tools.row_counts(current).get("users", 0)
            answer = "y" if copy == "yes" else (input(f"Copy your existing SQLite data ({users} users, all progress) "
                                                      "into MySQL? [Y/n] ").strip().lower() or "y")
            if users and answer.startswith("y"):
                print("[..] Copying...")
                db_tools.copy_database(current, url)
                print("[OK] Data copied. Your SQLite file is untouched (a backup).")
    except db_tools.DatabaseToolError as error:
        print(f"[X] {error}")
        return 1
    db_tools.set_env_database_url(url)
    print("[OK] .env now uses MySQL (the old line is kept as a comment).")
    print("     Restart the server (run.bat) to use it.")
    return 0


def db_info() -> int:
    from app import db_tools
    from app.config import get_settings
    url = get_settings().database_url
    shown = re.sub(r"//([^:/@]+):[^@]+@", r"//\1:****@", url)
    try:
        print(f"Database: {shown}  ({db_tools.check_connection(url)})")
    except db_tools.DatabaseToolError as error:
        print(f"Database: {shown}\n[X] {error}")
        return 1
    for table, count in db_tools.row_counts(url).items():
        print(f"  {table:<26} {count:>7}")
    return 0


def db_copy(source: str, target: str) -> int:
    from app import db_tools
    try:
        db_tools.copy_database(source, target)
    except db_tools.DatabaseToolError as error:
        print(f"[X] {error}")
        return 1
    print("[OK] Copy finished.")
    return 0


def ml_build() -> int:
    from app.ml.dataset import DatasetError, build
    from app.services import ml_service
    print("Building the dataset (downloads about 5 MB of public files the first time)...")
    try:
        manifest = build()
    except (DatasetError, OSError) as error:
        print(f"Could not build the dataset: {error}")
        return 1
    with SessionLocal() as db:
        dataset = ml_service.register_dataset(db, manifest)
        for split, info in manifest["files"].items():
            print(f"  {split:5} {info['rows']:5} rows  {info['classes']}")
        print(f"Dataset #{dataset.id} ({dataset.status}). Next: python -m app.cli ml-approve")
    return 0


def ml_approve(assume_yes: bool) -> int:
    from app.services import ml_service
    with SessionLocal() as db:
        dataset = ml_service.latest_dataset(db)
        if dataset is None:
            print("No dataset to approve. Run: python -m app.cli ml-build")
            return 1
        if dataset.status == "approved":
            print(f"Dataset #{dataset.id} is already approved (by {dataset.approved_by}).")
            return 0
        manifest = dataset.manifest_json
        print(f"Dataset #{dataset.id}: {manifest['name']}, fingerprint {dataset.fingerprint[:16]}...")
        for source in manifest["sources"]:
            print(f"  [{source['role']:10}] {source['project']:20} {source['licence']:24} sha256 {source['sha256'][:12]}...")
        for note in manifest["notes"]:
            print(f"  * {note}")
        if not assume_yes and input("Approve this dataset for training? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Not approved.")
            return 1
        ml_service.approve_dataset(db, dataset, getpass.getuser())
        print("Approved. Next: python -m app.cli ml-train")
    return 0


def ml_train(activate: bool = False) -> int:
    from app.services import ml_service
    print("Training Random Forest, Gradient Boosting, LSTM, Transformer, Autoencoder and the ensemble,")
    print("then the NSL-KDD benchmark (5-15 minutes)...")
    with SessionLocal() as db:
        try:
            version = ml_service.train_version(db)
            if activate and not version.is_active:
                version = ml_service.activate(db, version.version)
        except ml_service.MLError as error:
            print(error)
            return 1
        state = "active" if version.is_active else "saved, not active (python -m app.cli ml-activate %d)" % version.version
        print(f"Model version {version.version} {state}.")
    return 0


def ml_list() -> int:
    from app.services import ml_service
    with SessionLocal() as db:
        rows = ml_service.model_view(db, include_versions=True).get("versions", [])
        if not rows:
            print("No model versions yet. Run train-model.bat")
        for row in rows:
            print(f"  v{row['version']}  {'ACTIVE' if row['is_active'] else '      '}  accuracy {row['accuracy']}"
                  f"  macro F1 {row['macro_f1']}  hard-set detection {row['hard_detection']}")
    return 0


def ml_activate(number: int) -> int:
    from app.services import ml_service
    with SessionLocal() as db:
        try:
            ml_service.activate(db, number)
        except ml_service.MLError as error:
            print(error)
            return 1
    print(f"Version {number} is now active. Restart the server if it is running.")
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
    commands.add_parser("reset-password", help="give a user a temporary password").add_argument("username")
    mysql = commands.add_parser("mysql-setup", help="set up MySQL and switch CyberGuard to it")
    mysql.add_argument("--host", default="localhost")
    mysql.add_argument("--port", type=int, default=3306)
    mysql.add_argument("--root-user", default="root")
    mysql.add_argument("--copy", choices=("ask", "yes", "no"), default="ask")
    commands.add_parser("db-info", help="show the database in use and its row counts")
    copy = commands.add_parser("db-copy", help="copy every row from one database URL to another")
    copy.add_argument("source")
    copy.add_argument("target")
    commands.add_parser("ml-build", help="build the machine learning dataset")
    commands.add_parser("ml-approve", help="approve the dataset for training").add_argument("--yes", action="store_true")
    commands.add_parser("ml-train", help="train and evaluate a new model version").add_argument(
        "--activate", action="store_true", help="make the new version the one the website uses")
    commands.add_parser("ml-list", help="list model versions")
    commands.add_parser("ml-activate", help="activate a model version").add_argument("number", type=int)
    args = parser.parse_args(argv)

    if args.command == "ml-build":
        return ml_build()
    if args.command == "ml-approve":
        return ml_approve(args.yes)
    if args.command == "ml-train":
        return ml_train(args.activate)
    if args.command == "ml-list":
        return ml_list()
    if args.command == "ml-activate":
        return ml_activate(args.number)

    if args.command == "mysql-setup":
        return mysql_setup(args.host, args.port, args.root_user, args.copy)
    if args.command == "db-info":
        return db_info()
    if args.command == "db-copy":
        return db_copy(args.source, args.target)
    if args.command == "reset-password":
        return reset_user_password(args.username)
    if args.command == "create-admin":
        return create_admin(args.username, args.email)
    if args.command == "promote":
        return set_role(args.username, Role.ADMIN)
    if args.command == "demote":
        return set_role(args.username, Role.TRAINEE)
    return list_admins()


if __name__ == "__main__":
    sys.exit(main())
