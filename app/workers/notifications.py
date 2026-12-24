import logging
from threading import Thread

from cryptography.exceptions import InvalidTag

from app.database.pool import connect
from app.integrations.telegram import send
from app.modules.notifications import repository
from app.modules.notifications.service import decrypt

logger = logging.getLogger(__name__)


def deliver():
    with connect() as db:
        item = repository.claim_delivery(db)
    if not item:
        return False

    try:
        token = decrypt(item["project_id"], item["secret"])
    except (InvalidTag, ValueError, OSError):
        error, delay = "Недоступен ключ уведомлений", 0
    else:
        error, delay = send(token, item["chat_id"], item["message"])

    attempts = item["attempts"] + 1
    state = "sent"
    if error:
        state = "pending" if delay and attempts < 5 else "failed"
    delay = max(delay, 10 * 2 ** (attempts - 1))
    with connect() as db:
        repository.complete_delivery(db, item, state, error, delay)
    return True


def run(stop):
    while not stop.is_set():
        try:
            busy = deliver()
        except Exception:
            logger.warning("Notification queue unavailable")
            busy = False
        stop.wait(1 if busy else 3)


def start(stop):
    worker = Thread(target=run, args=(stop,), daemon=True)
    worker.start()
    return worker
