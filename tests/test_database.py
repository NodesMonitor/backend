import pytest

from app.core.config import DatabaseSettings
from app.database.pool import connect


def test_rollback_returns_connection(db_pool):
    before = db_pool.get_stats()["pool_available"]
    with pytest.raises(RuntimeError, match="abort"):
        with connect() as db:
            db.execute("CREATE TEMP TABLE should_rollback(id int)")
            raise RuntimeError("abort")
    with connect() as db:
        assert (
            db.execute("SELECT to_regclass('pg_temp.should_rollback') AS rel").fetchone()["rel"]
            is None
        )
    assert db_pool.get_stats()["pool_available"] >= before


def test_invalid_pool_size(monkeypatch):
    monkeypatch.setenv("BACKEND_POOL_SIZE", "0")
    with pytest.raises(ValueError):
        DatabaseSettings.from_env()
