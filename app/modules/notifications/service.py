import os
import re
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.errors import ServiceError
from app.database.pool import connect
from app.modules.notifications import repository
from app.modules.notifications.schemas import Channel

KEY = Path("/run/secrets/notifications")

LABELS = {"cpu": "CPU", "ram": "RAM", "disk": "Диск", "tcp": "TCP", "heartbeat": "Heartbeat"}
ACTIONS = {"open": "Проблема", "recovered": "Восстановлено", "disabled": "Проверка отключена"}


def cipher():
    return AESGCM(bytes.fromhex(KEY.read_text().strip()))


def encrypt(project, token):
    nonce = os.urandom(12)
    return nonce + cipher().encrypt(nonce, token.encode(), project.bytes)


def decrypt(project, secret):
    return cipher().decrypt(secret[:12], secret[12:], project.bytes).decode()


def enqueue(db, event, node):
    label = LABELS[event.source]
    if event.target:
        label += " · " + event.target
    if event.reading is not None:
        label += f" · {event.reading:.2f} % (порог {event.threshold} %)"
    message = f"NodeMonitor · {ACTIONS[event.action]}\n{node['name']} · {label}\n{event.effective.isoformat(timespec='seconds')}"
    repository.enqueue(db, event.event_id, event.action, message, node["project_id"])


def settings(account):
    with connect() as db:
        channel = repository.settings(db, account["project_id"])
        return channel or {"enabled": False, "chat_id": "", "message_thread_id": None}


def configure(data: Channel, account):
    project = account["project_id"]
    with connect() as db:
        current = repository.lock_channel(db, project)
        same_chat = current is not None and current["chat_id"] == data.chat_id
        thread = data.message_thread_id
        # Older clients omit the field. Only an explicit null clears an existing topic.
        if same_chat and "message_thread_id" not in data.model_fields_set:
            thread = current["message_thread_id"]
        result = {"enabled": data.enabled, "chat_id": data.chat_id, "message_thread_id": thread}
        value = data.token.get_secret_value() if data.token else ""
        if value:
            if not re.fullmatch(r"[1-9][0-9]{4,19}:[A-Za-z0-9_-]{30,100}", value):
                raise ServiceError(422, "Проверьте формат токена бота")
            try:
                secret = encrypt(project, value)
            except (ValueError, OSError):
                raise ServiceError(503, "Недоступен ключ уведомлений") from None
        elif not same_chat:
            raise ServiceError(422, "Для нового чата введите токен бота")
        elif current["enabled"] == data.enabled and current["message_thread_id"] == thread:
            return result
        else:
            secret = current["secret"]
        repository.save_channel(db, project, data.chat_id, thread, secret, data.enabled)
        repository.cancel(db, project)
    return result


def remove(account):
    with connect() as db:
        project = account["project_id"]
        repository.remove(db, project)
        repository.cancel(db, project)
    return {"ok": True}


def test(account):
    with connect() as db:
        channel = repository.request_test(db, account["project_id"])
        if not channel:
            raise ServiceError(409, "Включите Telegram или подождите 30 секунд перед повтором")
        return repository.enqueue_test(db, channel["project_id"], channel["revision"])


def history(account, offset: int):
    with connect() as db:
        return repository.history(db, account["project_id"], offset)
