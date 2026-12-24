from threading import Event

import pytest

from app.core.config import embedded_workers
from app.workers import events, notifications
from app.workers.runtime import workers


def test_worker_modes(monkeypatch):
    monkeypatch.delenv("BACKEND_WORKERS", raising=False)
    assert embedded_workers()
    monkeypatch.setenv("BACKEND_WORKERS", "external")
    assert not embedded_workers()
    monkeypatch.setenv("BACKEND_WORKERS", "typo")
    with pytest.raises(ValueError):
        embedded_workers()


def test_worker_shutdown(monkeypatch):
    running = [Event(), Event()]

    def consume(i, stop):
        running[i].set()
        stop.wait(3)

    monkeypatch.setattr(events, "run", lambda stop: consume(0, stop))
    monkeypatch.setattr(notifications, "run", lambda stop: consume(1, stop))
    with workers() as threads:
        assert all(event.wait(1) for event in running)
    assert all(not t.is_alive() for t in threads)
