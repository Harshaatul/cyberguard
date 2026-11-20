"""
Alembic environment: tells Alembic which database to upgrade and which models exist.

Common commands (run from the project folder with the venv active):
    alembic upgrade head                          apply all migrations
    alembic revision --autogenerate -m "message"  create a migration after changing models
    alembic history                               list migrations
    alembic downgrade -1                          undo the last migration
"""

from alembic import context
from sqlalchemy import engine_from_config, pool

import app.models  # noqa: F401  (imports every model so Alembic can see the tables)
from app.config import get_settings
from app.database import Base

config = context.config
config.set_main_option("sqlalchemy.url", get_settings().database_url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        # render_as_batch: SQLite cannot ALTER most columns in place, so Alembic
        # copies the table, changes it and swaps it back. This flag switches that on.
        context.configure(
            connection=connection, target_metadata=target_metadata, render_as_batch=True
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
