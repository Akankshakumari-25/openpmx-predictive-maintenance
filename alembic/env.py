"""Alembic environment configuration for OpenPMX."""
import os
import sys
from logging.config import fileConfig
from sqlalchemy import engine_from_config, pool
from alembic import context

# Add project root to sys.path so app modules are resolvable
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app.core.database import Base, DB_PATH

# Alembic Config object
config = context.config

# Interpret the config file for Python logging if present
if config.config_file_name is not None and os.path.exists(config.config_file_name):
    try:
        fileConfig(config.config_file_name, disable_existing_loggers=False)
    except Exception:
        pass

# Target metadata for autogenerate support
target_metadata = Base.metadata

def get_url() -> str:
    """
    Resolve the database URL dynamically without hardcoded credentials.
    Priority:
    1. Explicit sqlalchemy.url set in Alembic config (e.g. from runner/tests)
    2. OPENPMX_DATABASE_URL / DATABASE_URL environment variables
    3. Default to application SQLite DB_PATH
    """
    url = config.get_main_option("sqlalchemy.url")
    if url and url.strip():
        return url.strip()

    env_url = os.getenv("OPENPMX_DATABASE_URL") or os.getenv("DATABASE_URL")
    if env_url and env_url.strip():
        return env_url.strip()

    return f"sqlite:///{DB_PATH}"

def run_migrations_offline() -> None:
    """
    Run migrations in 'offline' mode.
    Configures context with just a URL and executes SQL to stdout or script.
    """
    url = get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,  # Crucial for SQLite compatibility
    )

    with context.begin_transaction():
        context.run_migrations()

def run_migrations_online() -> None:
    """
    Run migrations in 'online' mode.
    Creates an Engine (or reuses a supplied Connection) and associates it with the context.
    """
    # Check if a connection was explicitly injected via attributes (e.g. from tests)
    connectable = config.attributes.get("connection", None)

    if connectable is None:
        configuration = config.get_section(config.config_ini_section, {})
        configuration["sqlalchemy.url"] = get_url()
        connectable = engine_from_config(
            configuration,
            prefix="sqlalchemy.",
            poolclass=pool.NullPool,
        )

    if hasattr(connectable, "connect"):
        connection_context = connectable.connect()
    else:
        # Already a Connection or connection-like context
        connection_context = connectable

    with connection_context as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,  # Crucial for SQLite compatibility
        )

        with context.begin_transaction():
            context.run_migrations()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
