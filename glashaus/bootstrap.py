"""Bring the database up to date and seed the built-in accounts."""

from pathlib import Path

from alembic import command
from alembic.config import Config

from glashaus.accounts import seed_defaults
from glashaus.config import Settings
from glashaus.db import get_engine, init_engine, session_scope

MIGRATIONS = Path(__file__).parent / "migrations"


def migrate(url: str) -> None:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    with get_engine().begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


def bootstrap(settings: Settings) -> None:
    init_engine(settings.database_url)
    migrate(settings.database_url)
    with session_scope() as session:
        seed_defaults(session, settings)
