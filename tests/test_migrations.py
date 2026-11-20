"""
Run the REAL Alembic migrations on an empty database, exactly like `alembic upgrade head`
on your laptop, and check they produce the same tables as the models.

The other tests build tables directly from the models, so without this test a broken
migration file would only be discovered by a user.
"""

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

import app.models  # noqa: F401
from app.config import BASE_DIR
from app.database import Base


def test_migrations_upgrade_cleanly_and_match_models(tmp_path):
    url = f"sqlite:///{tmp_path / 'migrated.db'}"
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.attributes["database_url"] = url
    command.upgrade(config, "head")

    engine = create_engine(url)
    tables = set(inspect(engine).get_table_names())
    assert {"users", "xp_ledger", "lessons", "lesson_steps", "quiz_attempts"} <= tables
    with engine.connect() as connection:
        differences = compare_metadata(MigrationContext.configure(connection), Base.metadata)
    assert differences == [], differences
    engine.dispose()


def test_migrations_downgrade_to_nothing(tmp_path):
    url = f"sqlite:///{tmp_path / 'down.db'}"
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.attributes["database_url"] = url
    command.upgrade(config, "head")
    command.downgrade(config, "base")
    engine = create_engine(url)
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    engine.dispose()
