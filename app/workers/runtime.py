"""Background consumers, optionally hosted in a dedicated container."""

import signal
from contextlib import contextmanager
from threading import Event, Thread

from app.database.pool import database
from app.workers import applications, events, notifications


@contextmanager
def workers():
    stop = Event()
    threads = []
    try:
        for module in (events, notifications, applications):
            thread = Thread(target=module.run, args=(stop,), name=module.__name__, daemon=True)
            thread.start()
            threads.append(thread)
        yield threads
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=8)


def main():
    shutdown = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: shutdown.set())
    # Compose starts this process after the API has applied migrations.
    with database(), workers() as threads:
        while not shutdown.wait(1):
            if not all(thread.is_alive() for thread in threads):
                raise RuntimeError("Background worker exited")


if __name__ == "__main__":
    main()
