"""
Database tools: set up MySQL for CyberGuard and copy data between databases.

    python -m app.cli mysql-setup       create the MySQL database and user, switch .env to MySQL,
                                        create the tables, optionally copy your SQLite data across
    python -m app.cli db-copy FROM TO   copy every row from one database to another
    python -m app.cli db-info           which database the app is using, with row counts

Why both SQLite and MySQL? SQLite is a single file and needs no installation, so the project
runs anywhere in one click. MySQL (report section 3.5.1) is a database server: several apps and
users can share it, and it has its own backup and administration tools. The code is the same for
both because every query goes through SQLAlchemy; only DATABASE_URL in .env changes.
"""

import re
import secrets
from pathlib import Path

from sqlalchemy import create_engine, func, inspect, select

from app.config import BASE_DIR

ENV_FILE = BASE_DIR / ".env"
DB_NAME = "cyberguard"
DB_USER = "cyberguard"


class DatabaseToolError(Exception):
    pass


def mysql_url(password: str, host: str = "localhost", port: int = 3306,
              user: str = DB_USER, name: str = DB_NAME) -> str:
    return f"mysql+pymysql://{user}:{password}@{host}:{port}/{name}?charset=utf8mb4"


def create_mysql_database(root_user: str, root_password: str, host: str = "localhost",
                          port: int = 3306) -> str:
    """Log in as the MySQL administrator, create the database and a CyberGuard user with a new
    random password, and return that password. Running it again just sets a new password."""
    import pymysql

    password = secrets.token_urlsafe(24)
    try:
        connection = pymysql.connect(host=host, port=port, user=root_user, password=root_password)
    except pymysql.MySQLError as error:
        raise DatabaseToolError(f"Could not sign in to MySQL as '{root_user}': {error.args[-1]}") from error
    try:
        with connection.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` "
                           "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            cursor.execute(f"CREATE USER IF NOT EXISTS '{DB_USER}'@'localhost' IDENTIFIED BY %s", (password,))
            cursor.execute(f"ALTER USER '{DB_USER}'@'localhost' IDENTIFIED BY %s", (password,))
            # Only this one database: the CyberGuard user cannot touch anything else on the server.
            cursor.execute(f"GRANT ALL PRIVILEGES ON `{DB_NAME}`.* TO '{DB_USER}'@'localhost'")
            cursor.execute("FLUSH PRIVILEGES")
        connection.commit()
    finally:
        connection.close()
    return password


def set_env_database_url(url: str, env_file: Path = ENV_FILE) -> str | None:
    """Point DATABASE_URL in .env at `url`. The old line is kept as a comment. Returns the old URL."""
    text = env_file.read_text(encoding="utf-8") if env_file.exists() else ""
    match = re.search(r"^DATABASE_URL=(.*)$", text, flags=re.MULTILINE)
    old = match.group(1).strip() if match else None
    line = f"DATABASE_URL={url}"
    if match:
        text = text[:match.start()] + f"# previous: DATABASE_URL={old}\n{line}" + text[match.end():]
    else:
        text = text.rstrip("\n") + f"\n{line}\n"
    env_file.write_text(text, encoding="utf-8")
    return old


def row_counts(url: str) -> dict[str, int]:
    from app.database import Base, build_engine
    engine = build_engine(url)
    try:
        existing = set(inspect(engine).get_table_names())
        with engine.connect() as connection:
            return {table.name: connection.scalar(select(func.count()).select_from(table))
                    for table in Base.metadata.sorted_tables if table.name in existing}
    finally:
        engine.dispose()


def copy_database(source_url: str, target_url: str, log=print, chunk: int = 500) -> dict[str, int]:
    """Copy every row of every CyberGuard table from source to target.

    The target must already have the tables (alembic upgrade head) and must have no users yet,
    so nothing is ever overwritten. Tables are copied parents first (users before their XP)."""
    import app.models  # noqa: F401  (registers every table)
    from app.database import Base, build_engine

    source, target = build_engine(source_url), build_engine(target_url)
    copied: dict[str, int] = {}
    try:
        missing = [t.name for t in Base.metadata.sorted_tables
                   if t.name not in set(inspect(target).get_table_names())]
        if missing:
            raise DatabaseToolError(f"The target has no table {missing[0]}. Run 'alembic upgrade head' on it first.")
        with target.connect() as connection:
            users = Base.metadata.tables["users"]
            if connection.scalar(select(func.count()).select_from(users)):
                raise DatabaseToolError("The target database already has users. Copying stopped so "
                                        "that nothing is overwritten.")
        with source.connect() as reader, target.begin() as writer:
            for table in Base.metadata.sorted_tables:
                rows = [dict(row._mapping) for row in reader.execute(select(table))]
                for start in range(0, len(rows), chunk):
                    writer.execute(table.insert(), rows[start:start + chunk])
                copied[table.name] = len(rows)
                if rows:
                    log(f"  {table.name:<26} {len(rows):>7} rows")
    finally:
        source.dispose()
        target.dispose()
    return copied


def check_connection(url: str) -> str:
    """Connect and return the server version, or raise DatabaseToolError with a readable reason."""
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            if engine.dialect.name == "sqlite":
                return "SQLite " + connection.exec_driver_sql("select sqlite_version()").scalar()
            return "MySQL " + connection.exec_driver_sql("select version()").scalar()
    except Exception as error:  # noqa: BLE001 - shown to the person running the command
        raise DatabaseToolError(f"Cannot connect: {error.__class__.__name__}: {str(error).splitlines()[0]}") from error
    finally:
        engine.dispose()
