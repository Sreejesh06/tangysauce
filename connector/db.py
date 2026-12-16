"""
Dual-Backend Database Helper (`connector/db.py`).

SQLite is the default. PostgreSQL is used only when `CONNECTOR_DATABASE_URL` or
`DATABASE_URL` is a `postgres://` / `postgresql://` URI. The `psycopg` driver is
an optional extra (`pip install "azure-aispm[postgres]"`); it is imported lazily
so importing this module never requires it.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any, Literal

import config

StorageBackend = Literal["postgresql", "sqlite"]

DATABASE_URL_ENV_VARS: tuple[str, ...] = ("CONNECTOR_DATABASE_URL", "DATABASE_URL")


class PostgresDriverMissingError(RuntimeError):
    """Raised when a PostgreSQL URL is configured but `psycopg` is not installed."""


def is_postgres_url(url: str | None) -> bool:
    """Return True when `url` is a PostgreSQL connection URI."""
    low = str(url or "").strip().lower()
    return low.startswith("postgres://") or low.startswith("postgresql://")


def _env_database_url() -> str:
    for name in DATABASE_URL_ENV_VARS:
        val = os.getenv(name, "").strip()
        if val:
            return val
    return ""


def resolve_database_url(
    database_url: str | None = None,
    *,
    load_dotenv: bool = True,
) -> str:
    """Resolve `CONNECTOR_DATABASE_URL` or `DATABASE_URL` from env (optionally loading .env)."""
    if database_url is not None:
        return str(database_url).strip()
    val = _env_database_url()
    if val or not load_dotenv:
        return val
    config.load_env()
    return _env_database_url()


def resolve_backend(
    db_path: Path | None,
    database_url: str | None,
) -> tuple[StorageBackend, str]:
    """Pick the backend for a store.

    An explicit `database_url` wins; an explicit `db_path` pins SQLite (keeps
    tests/local callers deterministic); otherwise the environment decides.
    """
    if database_url is not None:
        resolved = str(database_url).strip()
    elif db_path is not None:
        resolved = ""
    else:
        resolved = resolve_database_url()
    if is_postgres_url(resolved):
        return "postgresql", resolved
    return "sqlite", ""


def active_storage_backend(*, load_dotenv: bool = True) -> StorageBackend:
    """Return the configured active backend name (`postgresql` or `sqlite`)."""
    return "postgresql" if is_postgres_url(resolve_database_url(load_dotenv=load_dotenv)) else "sqlite"


def adapt_sql(sql: str, backend: StorageBackend) -> str:
    """Translate SQLite `?` placeholders to PostgreSQL `%s` placeholders.

    Callers must not embed literal `?` or `%` characters in SQL text; pass
    values as parameters instead.
    """
    if backend == "postgresql":
        return sql.replace("?", "%s")
    return sql


def _import_psycopg() -> tuple[Any, Any]:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise PostgresDriverMissingError(
            "A PostgreSQL DATABASE_URL is configured but the 'psycopg' driver is not installed. "
            "Install the optional extra: pip install \"azure-aispm[postgres]\" "
            "(or unset DATABASE_URL / CONNECTOR_DATABASE_URL to use local SQLite)."
        ) from exc
    return psycopg, dict_row


def open_db_connection(
    backend: StorageBackend,
    *,
    database_url: str = "",
    db_path: Path | None = None,
) -> Any:
    """Open a PostgreSQL (`psycopg`, dict rows) or SQLite (`sqlite3.Row`) connection.

    Both connection types support `with conn:` (commit on success) plus
    `conn.execute(...)` returning a cursor with `fetchone`/`fetchall`.
    """
    if backend == "postgresql":
        psycopg, dict_row = _import_psycopg()
        return psycopg.connect(database_url, row_factory=dict_row, connect_timeout=10)

    if db_path is None:
        raise ValueError("db_path is required for sqlite backend")
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn
