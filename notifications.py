import http.client
import json
import logging
import os
from pathlib import Path
from threading import Thread

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.database.pool import connect

KEY = Path("/run/secrets/notifications")
logger = logging.getLogger(__name__)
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
    db.execute("""
        INSERT INTO deliveries(project_id,revision,event_id,kind,message)
        SELECT project_id,revision,%s,%s,%s FROM telegram_channels
        WHERE project_id=%s AND enabled FOR SHARE
    """, (event.event_id, event.action, message, node["project_id"]))


def send(token, chat, message):
    # No redirect following, URL logging, HTTP debug output or raw API errors.
    client = http.client.HTTPSConnection("api.telegram.org", timeout=6)
    try:
        body = json.dumps({"chat_id": chat, "text": message,
                           "link_preview_options": {"is_disabled": True}})
        client.request("POST", f"/bot{token}/sendMessage", body,
                       {"Content-Type": "application/json"})
        response = client.getresponse()
        if response.status >= 500:
            return "Сбой Telegram", 1
        data = json.loads(response.read(65536))
        if response.status == 200 and data.get("ok") is True:
            return None, 0
        if response.status == 429:
            return "Лимит Telegram", max(1, int(data.get("parameters", {}).get("retry_after", 30)))
        return "Проверьте токен, ID чата и права бота", 0
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError):
        return "Ошибка соединения с Telegram", 1
    finally:
        client.close()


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
        db.execute("""
            UPDATE deliveries SET state=%s,attempts=%s,error=%s,
                next_at=CASE WHEN %s THEN clock_timestamp()+make_interval(secs=>%s) END,
                sent_at=CASE WHEN %s THEN clock_timestamp() END WHERE id=%s
        """, (state, attempts, error, state == "pending", delay, state == "sent", item["id"]))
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


class Channel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)
    enabled: bool
    chat_id: str = Field(pattern=r"^-?[1-9][0-9]{0,18}$")
    token: SecretStr | None = None


def routes(user):
    import re
    router = APIRouter(prefix="/api/notifications")

    @router.get("")
    def settings(account=Depends(user)):
        with connect() as db:
            channel = db.execute("""
                SELECT enabled,chat_id FROM telegram_channels WHERE project_id=%s
            """, (account["project_id"],)).fetchone()
            return channel or {"enabled": False, "chat_id": ""}

    @router.post("")
    def configure(data: Channel, account=Depends(user)):
        project = account["project_id"]
        with connect() as db:
            current = db.execute("""
                SELECT * FROM telegram_channels WHERE project_id=%s FOR UPDATE
            """, (project,)).fetchone()
            value = data.token.get_secret_value() if data.token else ""
            if value:
                if not re.fullmatch(r"[1-9][0-9]{4,19}:[A-Za-z0-9_-]{30,100}", value):
                    raise HTTPException(422, "Проверьте формат токена бота")
                try:
                    secret = encrypt(project, value)
                except (ValueError, OSError):
                    raise HTTPException(503, "Недоступен ключ уведомлений") from None
            elif not current or current["chat_id"] != data.chat_id:
                raise HTTPException(422, "Для нового чата введите токен бота")
            elif current["enabled"] == data.enabled:
                return {"enabled": data.enabled, "chat_id": data.chat_id}
            else:
                secret = current["secret"]
            db.execute("""
                INSERT INTO telegram_channels(project_id,chat_id,secret,enabled)
                VALUES (%s,%s,%s,%s) ON CONFLICT(project_id) DO UPDATE SET
                chat_id=excluded.chat_id,secret=excluded.secret,enabled=excluded.enabled,
                revision=excluded.revision
            """, (project, data.chat_id, secret, data.enabled))
            cancel(db, project)
        return {"enabled": data.enabled, "chat_id": data.chat_id}

    @router.post("/remove")
    def remove(account=Depends(user)):
        with connect() as db:
            project = account["project_id"]
            db.execute("DELETE FROM telegram_channels WHERE project_id=%s", (project,))
            cancel(db, project)
        return {"ok": True}

    @router.post("/test", status_code=202)
    def test(account=Depends(user)):
        with connect() as db:
            channel = db.execute("""
                UPDATE telegram_channels SET tested_at=now() WHERE project_id=%s AND enabled
                AND (tested_at IS NULL OR tested_at<=now()-interval '30 seconds')
                RETURNING project_id,revision
            """, (account["project_id"],)).fetchone()
            if not channel:
                raise HTTPException(409, "Включите Telegram или подождите 30 секунд перед повтором")
            return db.execute("""
                INSERT INTO deliveries(project_id,revision,kind,message)
                VALUES (%s,%s,'test','NodeMonitor · Проверка доставки уведомлений') RETURNING id
            """, (channel["project_id"], channel["revision"])).fetchone()

    @router.get("/history")
    def history(account=Depends(user), offset: int = Query(0, ge=0)):
        with connect() as db:
            return db.execute("""
                SELECT id,kind,message,state,attempts,created_at,next_at,sent_at,error
                FROM deliveries WHERE project_id=%s ORDER BY id DESC LIMIT 25 OFFSET %s
            """, (account["project_id"], offset)).fetchall()

    return router


def cancel(db, project):
    db.execute("""
        UPDATE deliveries SET state='cancelled',next_at=NULL,error=NULL
        WHERE project_id=%s AND state='pending'
    """, (project,))
