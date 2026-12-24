"""Запускать только с отдельной тестовой базой."""

from uuid import uuid4

from app.database.pool import connect
from app.modules.incidents.schemas import Transition
from app.modules.incidents.service import persist


def test_notification_delivery(accounts, monkeypatch, tmp_path):
    from app.modules.notifications import service as channels
    from app.workers import notifications

    a, b = accounts
    path = "/api/notifications"
    key = tmp_path / "key"
    key.write_text("ab" * 32)
    monkeypatch.setattr(channels, "KEY", key)
    sent = []

    def fake_send(token, chat, message):
        sent.append((token, chat, message))
        return ("Ошибка соединения", 30) if len(sent) == 1 else (None, 0)

    monkeypatch.setattr(notifications, "send", fake_send)
    token = "123456:" + "x" * 35
    channel = {"enabled": True, "chat_id": "-123456"}
    assert a.post(path, json=channel).status_code == 422
    assert a.post(path, json={**channel, "token": "bad"}).status_code == 422
    assert a.post(path, json={**channel, "token": token}).json() == channel
    assert a.get(path).json() == channel
    assert not b.get(path).json()["enabled"]
    assert b.post(path + "/test").status_code == 409
    assert a.post(path, json={**channel, "chat_id": "222"}).status_code == 422
    assert a.post(path + "/test").status_code == 202
    assert a.post(path + "/test").status_code == 409
    assert notifications.deliver()
    retry = a.get(path + "/history").json()[0]
    assert retry["state"] == "pending" and retry["attempts"] == 1
    project = a.get("/api/me").json()["project_id"]
    with connect() as db:
        enc = db.execute(
            "SELECT secret FROM telegram_channels WHERE project_id=%s", (project,)
        ).fetchone()
        assert token.encode() not in enc["secret"]
        db.execute("UPDATE deliveries SET next_at=now() WHERE id=%s", (retry["id"],))
    assert notifications.deliver()
    assert sent[0] == sent[1] and sent[0][:2] == (token, "-123456")
    node = a.post("/api/nodes", json={"name": "Node"}).json()["id"]
    opened = Transition(
        event_id=uuid4(),
        incident_id=uuid4(),
        node_id=node,
        source="cpu",
        target="",
        reading=91.4,
        threshold=90,
        hold_minutes=5,
        action="open",
        effective="2026-01-01T10:00:30Z",
        detected="2026-01-01T10:05:30Z",
    )
    persist(opened)
    persist(opened)
    persist(opened.model_copy(update={"action": "recovered", "event_id": uuid4()}))
    assert notifications.deliver() and notifications.deliver()
    assert not notifications.deliver()
    history = a.get(path + "/history").json()
    assert [r["kind"] for r in history] == ["recovered", "open", "test"]
    assert all(r["state"] == "sent" and r["sent_at"] for r in history)
    assert "CPU" in history[1]["message"] and token not in str(history)
    assert b.get(path + "/history").json() == []
    monkeypatch.setattr(notifications, "send", lambda *_: ("Ошибка соединения", 1))
    persist(
        opened.model_copy(update={"event_id": uuid4(), "incident_id": uuid4(), "source": "ram"})
    )
    for _ in range(5):
        with connect() as db:
            db.execute(
                "UPDATE deliveries SET next_at=now() WHERE project_id=%s AND state='pending'",
                (project,),
            )
        assert notifications.deliver()
    failed = a.get(path + "/history").json()[0]
    assert failed["state"] == "failed" and failed["attempts"] == 5 and failed["next_at"] is None
    persist(opened.model_copy(update={"event_id": uuid4(), "incident_id": uuid4()}))
    assert a.post(path, json={**channel, "enabled": False}).is_success
    assert a.get(path + "/history").json()[0]["state"] == "cancelled"
    assert a.post(path + "/remove").is_success
    assert a.get(path).json()["chat_id"] == ""


def test_telegram_protocol(monkeypatch):
    from app.integrations import telegram as notifications

    class Client:
        status = 429

        def __init__(self, host, timeout):
            assert host == "api.telegram.org" and timeout < 10

        def request(self, method, path, body, headers):
            assert method == "POST" and path.endswith("/sendMessage")

        def getresponse(self):
            return self

        def read(self, size):
            return b'{"ok":false,"parameters":{"retry_after":42}}'

        def close(self):
            pass

    monkeypatch.setattr(notifications.http.client, "HTTPSConnection", Client)
    assert notifications.send("fixture", "1", "test")[1] == 42
    Client.status = 403
    assert notifications.send("fixture", "1", "test")[1] == 0


def test_delivery_lease_recovery_and_cancellation(accounts, monkeypatch, tmp_path):
    from app.modules.notifications import repository, service
    from app.workers import notifications

    key = tmp_path / "key"
    key.write_text("cd" * 32)
    monkeypatch.setattr(service, "KEY", key)
    client, _ = accounts
    path = "/api/notifications"
    channel = {"enabled": True, "chat_id": "-123456", "token": "123456:" + "x" * 35}
    assert client.post(path, json=channel).is_success
    assert client.post(path + "/test").status_code == 202
    with connect() as db:
        lost = repository.claim_delivery(db)
    with connect() as db:
        assert repository.claim_delivery(db) is None
        db.execute("UPDATE deliveries SET next_at=now() WHERE id=%s", (lost["id"],))

    def slow_send(*args):
        with connect() as db:
            db.execute("SET LOCAL lock_timeout='500ms'")
            db.execute("SELECT id FROM deliveries WHERE id=%s FOR UPDATE NOWAIT", (lost["id"],))
            assert repository.complete_delivery(db, lost, "sent", None, 0) == 0
        assert client.post(path + "/remove").is_success
        return None, 0

    monkeypatch.setattr(notifications, "send", slow_send)
    assert notifications.deliver()
    assert client.get(path + "/history").json()[0]["state"] == "cancelled"
    assert not notifications.deliver()
