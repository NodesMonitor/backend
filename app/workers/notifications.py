import logging
from threading import Thread

from cryptography.exceptions import InvalidTag

from app.database.pool import connect
from app.integrations.telegram import send
from app.modules.notifications.service import decrypt

logger = logging.getLogger(__name__)


def deliver():
    with connect() as db:
        item = db.execute("""
            SELECT d.id,d.project_id,d.attempts,d.message,c.chat_id,c.secret
            FROM deliveries d JOIN telegram_channels c USING(project_id,revision)
            WHERE d.state='pending' AND d.next_at<=now() AND c.enabled AND NOT EXISTS (
                SELECT 1 FROM deliveries p WHERE p.project_id=d.project_id
                AND p.state='pending' AND p.id<d.id
            ) ORDER BY d.next_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
        """).fetchone()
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
        db.execute(
            """
            UPDATE deliveries SET state=%s,attempts=%s,error=%s,
                next_at=CASE WHEN %s THEN clock_timestamp()+make_interval(secs=>%s) END,
                sent_at=CASE WHEN %s THEN clock_timestamp() END WHERE id=%s
        """,
            (state, attempts, error, state == "pending", delay, state == "sent", item["id"]),
        )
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
