"""
Dual-Backend Database Helper (`connector/db.py`).

Uses PostgreSQL via `psycopg` when `CONNECTOR_DATABASE_URL` or `DATABASE_URL`
starts with `postgres://` or `postgresql://` (with `dict_row` and TLS/sslmode
support), and falls back cleanly to local `sqlite3` otherwise.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any, Literal

import config

StorageBackend = Literal["postgresql", "sqlite"]


def is_postgres_url(url: str | None) -> bool:
    """Return True when `url` is a PostgreSQL connection URI."""
    low = str(url or "").strip().lower()
    return low.startswith("postgres://") or low.startswith("postgresql://")


def resolve_database_url(
    database_url: str | None = None,
    *,
    load_dotenv: bool = True,
) -> str:
    """Resolve `CONNECTOR_DATABASE_URL` or `DATABASE_URL` from env (optionally loading .env)."""
    if database_url is not None:
        return str(database_url).strip()

    val = (
        os.getenv("CONNECTOR_DATABASE_URL", "").strip()
        or os.getenv("DATABASE_URL", "").strip()
    )
    if val:
        return val

    if load_dotenv:
        config.load_env()
        val = (
            os.getenv("CONNECTOR_DATABASE_URL", "").strip()
            or os.getenv("DATABASE_URL", "").strip()
        )
    return val


def active_storage_backend(*, load_dotenv: bool = True) -> StorageBackend:
    """Return the configured active backend name (`postgresql` or `sqlite`)."""
    return "postgresql" if is_postgres_url(resolve_database_url(load_dotenv=load_dotenv)) else "sqlite"


def adapt_sql(sql: str, backend: StorageBackend) -> str:
    """Translate SQLite `?` placeholders to PostgreSQL `%s` placeholders."""
    if backend == "postgresql":
        return sql.replace("?", "%s")
    return sql


def open_db_connection(
    backend: StorageBackend,
    *,
    database_url: str = "",
    db_path: Path | None = None,
) -> Any:
    """Open a PostgreSQL (`psycopg`) or SQLite connection with dict/row mapping."""
    if backend == "postgresql":
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(
            database_url,
            row_factory=dict_row,
            connect_timeout=10,
        )

    if db_path is None:
        raise ValueError("db_path is required for sqlite backend")
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn
