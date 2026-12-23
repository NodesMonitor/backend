"""One synchronous connection pool per process, shared by HTTP, RPC and workers."""

from contextlib import contextmanager

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.core.config import DatabaseSettings

_pool: ConnectionPool | None = None


@contextmanager
def database(settings: DatabaseSettings | None = None):
    global _pool
    if _pool is not None:
        raise RuntimeError("Database already started")
    cfg = settings or DatabaseSettings.from_env()
    pool = ConnectionPool(
        kwargs=dict(
            host=cfg.host,
            dbname=cfg.database,
            user=cfg.user,
            password=cfg.password_file.read_text().strip(),
            connect_timeout=3,
            row_factory=dict_row,
        ),
        min_size=1,
        max_size=cfg.max_connections,
        timeout=3,
        check=ConnectionPool.check_connection,
        open=False,
    )
    try:
        pool.open(wait=True, timeout=10)
        _pool = pool
        yield pool
    finally:
        _pool = None
        pool.close()


def connect():
    if _pool is None:
        raise RuntimeError("Database not started")
    return _pool.connection()
