"""Запускать только с отдельной тестовой базой."""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from api import app
from access import Access, redeem
from backend.v1.access_pb2 import FleetRequest, UserRequest
from common.v1.identity_pb2 import Credential, Enrollment
from store import connect, digest, hasher, migrate
from incidents import Transition, persist


@pytest.fixture
def accounts(monkeypatch):
    monkeypatch.setenv("AGENT_ENDPOINT", "agent.test:443")
    migrate()
    projects, clients = [], []
    try:
        for i in range(2):
            name = str(uuid4())
            with connect() as db:
                project = db.execute("INSERT INTO projects(name) VALUES ('test') RETURNING id").fetchone()["id"]
                projects.append(project)
                db.execute("INSERT INTO users(login,password_hash,project_id) VALUES (%s,%s,%s)",
                           (name, hasher.hash(name), project))
            client = TestClient(app, base_url="https://testserver", headers={"x-nm-request": "1"})
            assert client.get("/api/nodes").status_code == 401
            assert client.post("/api/login", json={"login": name, "password": name}).status_code == 200
            clients.append(client)
        yield clients
    finally:
        with connect() as db:
            db.execute("DELETE FROM nodes WHERE project_id=ANY(%s)", (projects,))
            db.execute("DELETE FROM users WHERE project_id=ANY(%s)", (projects,))
            db.execute("DELETE FROM projects WHERE id=ANY(%s)", (projects,))


def test_access_and_single_use(accounts):
    a, b = accounts
    r = a.post("/api/nodes", json={"name": "Node"}).json()
    node, token = r["token"].split(".")
    assert b.get("/api/nodes").json() == []
    assert b.post(f"/api/nodes/{node}/token").status_code == 404
    assert b.post(f"/api/nodes/{node}/revoke").status_code == 404

    def attempt(_):
        with connect() as db:
            return redeem(db, node, token)

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sum(bool(r) for r in results) == 1
    assert attempt(0) is None
    assert a.post("/api/logout").is_success
    assert a.get("/api/nodes").status_code == 401


def test_install_command(accounts, monkeypatch, tmp_path):
    import hashlib
    import installer
    script = tmp_path / "agent.sh"
    monkeypatch.setattr(installer, "SCRIPT", script)
    a, b = accounts
    node = a.post("/api/nodes", json={"name": "Test"}).json()
    assert "command" not in node
    script.write_bytes(b"fixture")
    url = f"/api/nodes/{node['id']}/token"
    assert b.post(url).status_code == 404
    response = a.post(url)
    info = response.json()
    assert response.headers["Cache-Control"] == "no-store"
    assert info["name"] == "Test"
    assert info["command"].endswith("<<<" + info["token"] + "); }")
    assert info["token"] not in info["manual_command"]
    assert "https://agent.test:443/install/agent.sh" in info["command"]
    assert hashlib.sha256(b"fixture").hexdigest() in info["command"]
    assert not installer.commands("invalid;id:443", info["token"])
    with connect() as db:
        assert redeem(db, node["id"], node["token"].split(".")[1]) is None
        assert redeem(db, node["id"], info["token"].split(".")[1])
        assert redeem(db, node["id"], info["token"].split(".")[1]) is None


def test_incident_replay_and_scope(accounts):
    a, b = accounts
    node = a.post("/api/nodes", json={"name": "Node"}).json()["id"]
    opened = Transition(event_id=uuid4(), incident_id=uuid4(), node_id=node, source="heartbeat",
                        target="", action="open", effective="2026-01-01T10:00:30Z",
                        detected="2026-01-01T10:01:30Z")
    closed = Transition(**{**opened.model_dump(), "event_id": uuid4(), "action": "recovered",
                           "effective": "2026-01-01T10:02:00Z", "detected": "2026-01-01T10:02:02Z"})
    persist(opened)
    persist(opened)
    assert len(a.get("/api/incidents?active=true").json()) == 1
    assert a.get("/api/incidents/active-count").json() == {"total": 1}
    assert b.get("/api/incidents/active-count").json() == {"total": 0}
    assert b.get("/api/incidents").json() == []
    persist(closed)
    persist(opened)
    persist(closed)
    assert a.get("/api/incidents?active=true").json() == []
    assert a.get("/api/incidents/active-count").json() == {"total": 0}
    rows = a.get("/api/incidents").json()
    assert len(rows) == 1 and rows[0]["resolution"] == "recovered"
    assert rows[0]["started_at"] != rows[0]["detected_at"]


def test_project_rules_and_mounts(accounts):
    a, b = accounts
    rule = {"threshold": 84, "hold_minutes": 0, "enabled": True}
    for bad in [{"threshold": 0}, {"threshold": 100}, {"hold_minutes": -1},
                {"hold_minutes": 1441}, {"enabled": "true"}, {"project_id": str(uuid4())}]:
        assert a.post("/api/rules/disk", json={**rule, **bad}).status_code == 422
    assert a.post("/api/rules/tcp", json=rule).status_code == 422
    assert a.post("/api/rules/disk", json=rule).json() == rule
    assert a.get("/api/rules").json()["disk"] == rule
    assert not b.get("/api/rules").json()["disk"]["enabled"]
    node, token = a.post("/api/nodes", json={"name": "Node"}).json()["token"].split(".")
    with connect() as db:
        assert redeem(db, node, token)
        settings = db.execute("SELECT * FROM backend.enabled_rules() WHERE node_id=%s", (node,)).fetchall()
        assert len(settings) == 1 and settings[0]["threshold"] == 84
        assert not db.execute("SELECT has_table_privilege('monitoring','backend.alert_rules','SELECT') AS ok").fetchone()["ok"]
    for mount in ["/", "/var"]:
        persist(Transition(event_id=uuid4(), incident_id=uuid4(), node_id=node, source="disk",
                           target=mount, reading=91.4, threshold=84, hold_minutes=0, action="open",
                           effective="2026-01-01T10:00:30Z", detected="2026-01-01T10:00:30Z"))
    assert {r["target"] for r in a.get("/api/incidents").json()} == {"/", "/var"}
    assert b.get("/api/incidents").json() == []


def test_notification_delivery(accounts, monkeypatch, tmp_path):
    import notifications
    a, b = accounts
    path = "/api/notifications"
    key = tmp_path / "key"
    key.write_text("ab" * 32)
    monkeypatch.setattr(notifications, "KEY", key)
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
        enc = db.execute("SELECT secret FROM telegram_channels WHERE project_id=%s", (project,)).fetchone()
        assert token.encode() not in enc["secret"]
        db.execute("UPDATE deliveries SET next_at=now() WHERE id=%s", (retry["id"],))
    assert notifications.deliver()
    assert sent[0] == sent[1] and sent[0][:2] == (token, "-123456")
    node = a.post("/api/nodes", json={"name": "Node"}).json()["id"]
    opened = Transition(event_id=uuid4(), incident_id=uuid4(), node_id=node, source="cpu",
                        target="", reading=91.4, threshold=90, hold_minutes=5, action="open",
                        effective="2026-01-01T10:00:30Z", detected="2026-01-01T10:05:30Z")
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
    persist(opened.model_copy(update={"event_id": uuid4(), "incident_id": uuid4(), "source": "ram"}))
    for _ in range(5):
        with connect() as db:
            db.execute("UPDATE deliveries SET next_at=now() WHERE project_id=%s AND state='pending'",
                       (project,))
        assert notifications.deliver()
    failed = a.get(path + "/history").json()[0]
    assert failed["state"] == "failed" and failed["attempts"] == 5 and failed["next_at"] is None
    persist(opened.model_copy(update={"event_id": uuid4(), "incident_id": uuid4()}))
    assert a.post(path, json={**channel, "enabled": False}).is_success
    assert a.get(path + "/history").json()[0]["state"] == "cancelled"
    assert a.post(path + "/remove").is_success
    assert a.get(path).json()["chat_id"] == ""


def test_telegram_protocol(monkeypatch):
    import notifications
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


def test_updates(accounts, tmp_path, monkeypatch):
    import updates
    from backend.v1.access_pb2 import UpdateRequest
    from common.v1.update_pb2 import UpdateResult
    monkeypatch.setattr(updates, "ROOT", tmp_path)
    (tmp_path / "agent-0.4.0-amd64.nmu").write_bytes(b"fixture")
    a, b = accounts
    node, token = a.post("/api/nodes", json={"name": "Node"}).json()["token"].split(".")
    url = "/api/updates/" + node
    data = {"component": "agent", "version": "0.4.0"}
    assert a.post(url, json=data).status_code == 404
    with connect() as db:
        credential = redeem(db, node, token)
    req = UpdateRequest(credential=credential, arch="amd64", agent_version="0.3.1", helper_version="0.3.1")
    def exchange():
        with connect() as db:
            return updates.exchange(db, req)
    assert not exchange().id
    assert b.post(url, json=data).status_code == 404
    assert a.post(url, json={**data, "command": "custom"}).status_code == 422
    assert a.post(url, json={**data, "version": "../0"}).status_code == 422
    (tmp_path / "agent-1.0.0-amd64.nmu").write_bytes(b"fixture")
    assert a.post(url, json={**data, "version": "1.0.0"}).status_code == 422
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _: a.post(url, json=data), range(2)))
    assert sorted(r.status_code for r in replies) == [201,409]
    job = exchange()
    assert job.node_id == node and job == exchange()
    req.result.CopyFrom(UpdateResult(id=str(uuid4()), stage="succeeded"))
    assert exchange() == job
    req.result.id = job.id
    exchange()
    assert a.get("/api/updates").json()["jobs"][0]["stage"] == "delivered"
    req.agent_version = "0.4.0"
    assert not exchange().id and not exchange().id
    history = a.get("/api/updates").json()
    assert [r["stage"] for r in history["audit"]] == ["succeeded","delivered","queued"]
    assert history["jobs"][0]["installed"] == "0.4.0"
    assert all(not b.get("/api/updates").json()[key] for key in ["audit","jobs","devices"])
    assert a.post(url, json=data).status_code == 422
    assert a.post(f"/api/nodes/{node}/revoke").is_success
    assert exchange() is None


def test_tcp_consent(accounts, monkeypatch):
    a, _ = accounts
    data = {"name": "Node", "tcp_target": "1.1.1.1:443"}
    monkeypatch.delenv("TCP_TARGETS", raising=False)
    assert a.post("/api/nodes", json=data).status_code == 422
    for bad in ["127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "10.0.0.1:443",
                "redis:6379", "1.1.1.1:0", "[::ffff:7f00:1]:80", "224.1.2.3:53"]:
        monkeypatch.setenv("TCP_TARGETS", bad)
        assert a.post("/api/nodes", json={**data, "tcp_target": bad}).status_code == 422
    monkeypatch.setenv("TCP_TARGETS", data["tcp_target"])
    assert a.post("/api/nodes", json=data).is_success


def test_tcp_settings(accounts, monkeypatch):
    a, b = accounts
    monkeypatch.setenv("TCP_PEER_FROM_NGINX", "1")
    monkeypatch.delenv("TCP_TARGETS", raising=False)
    node, token = a.post("/api/nodes", json={"name":"Test","ip":"1.1.1.1"}).json()["token"].split(".")
    url = f"/api/nodes/{node}/tcp"
    data = dict(enabled=True, host="1.1.1.1", ports=[443, 8443], interval=60, timeout=2, failures=3)
    assert a.post(url, json=data).status_code == 422
    with connect() as db:
        cred = redeem(db, node, token)
        db.execute("SELECT backend.observe_peer(%s,%s,%s)", (node,b"invalid","1.1.1.1"))
    assert a.post(url, json=data).status_code == 422
    def observe(address):
        with connect() as db:
            db.execute("SELECT backend.observe_peer(%s,%s,%s)", (node,digest(cred.key),address))
    observe("1.1.1.1")
    assert b.post(url,json=data).status_code == 404
    for bad in [dict(ports=[]),dict(ports=[80,80]),dict(ports=[0]),dict(ports=[True]),
                dict(ports=list(range(1,7))),dict(host="8.8.8.8"),dict(host="127.0.0.1"),
                dict(interval=1),dict(timeout=4),dict(failures=0)]:
        assert a.post(url,json={**data,**bad}).status_code == 422
    assert a.post(url,json=data).is_success
    assert a.post(f"/api/nodes/{node}/edit", json={"name":"Renamed"}).is_success
    row=a.get("/api/nodes").json()[0]
    assert row["tcp_target"]=="1.1.1.1:443" and row["tcp_extra"]==["1.1.1.1:8443"]
    assert row["tcp_interval"]==60 and not row["tcp_paused"]
    observe("10.0.0.1")
    assert a.get("/api/nodes").json()[0]["tcp_paused"]
    assert a.post(url,json=data).status_code == 422
    assert a.post(url,json={"enabled":False}).is_success
    assert a.get("/api/nodes").json()[0]["tcp_target"]==""


def test_expiry_and_revocation(accounts):
    a, _ = accounts
    node, token = a.post("/api/nodes", json={"name": "Node"}).json()["token"].split(".")
    with connect() as db:
        assert not redeem(db, uuid4(), token)
        db.execute("UPDATE nodes SET token_expires=now() WHERE id=%s", (node,))
        assert not redeem(db, node, token)
    new = a.post(f"/api/nodes/{node}/token").json()["token"].split(".")[1]
    assert a.post(f"/api/nodes/{node}/revoke").is_success
    with connect() as db:
        assert not redeem(db, node, new)


def test_internal_authorization(accounts):
    class Context:
        def abort(self, code, message):
            raise PermissionError(message)

    a, b = accounts
    rpc, context = Access(), Context()
    node, token = a.post("/api/nodes", json={"name": "Node"}).json()["token"].split(".")
    credential = rpc.Register(Enrollment(node_id=node, token=token), context)
    def fallback(candidate):
        with connect() as db:
            return db.execute("SELECT backend.agent_authorized(%s, %s) AS ok",
                              (node, digest(candidate))).fetchone()["ok"]

    assert fallback(credential.key)
    assert not fallback(str(uuid4()))
    with connect() as db:
        assert not db.execute("SELECT has_table_privilege('monitoring', 'backend.nodes', 'SELECT') AS ok").fetchone()["ok"]
        assert db.execute("SELECT has_function_privilege('monitoring', 'backend.agent_authorized(uuid,bytea)', 'EXECUTE') AS ok").fetchone()["ok"]
    assert a.post(f"/api/nodes/{node}/revoke?token_only=true").status_code == 404
    rpc.CheckAgent(credential, context)
    with pytest.raises(PermissionError):
        rpc.CheckAgent(Credential(node_id=str(uuid4()), key=credential.key), context)
    request = UserRequest(node_id=node, session=a.cookies["__Host-nm"])
    fleet = FleetRequest(session=request.session)
    assert list(rpc.ListNodes(fleet, context).node_ids) == [node]
    assert not rpc.ListNodes(FleetRequest(session=b.cookies["__Host-nm"]), context).node_ids
    rpc.CheckUser(request, context)
    with pytest.raises(PermissionError):
        rpc.CheckUser(UserRequest(node_id=node, session=b.cookies["__Host-nm"]), context)
    assert a.post(f"/api/nodes/{node}/revoke").is_success
    assert not fallback(credential.key)
    with pytest.raises(PermissionError):
        rpc.CheckAgent(credential, context)
    assert a.post("/api/logout").is_success
    with pytest.raises(PermissionError):
        rpc.ListNodes(fleet, context)
    with pytest.raises(PermissionError):
        rpc.CheckUser(request, context)


def test_fleet_management(accounts):
    a, b = accounts
    data = {"name": "Node", "group_name": "A", "ip": "192.0.2.1"}
    result = a.post("/api/nodes", json=data).json()
    url = "/api/nodes/" + result["id"]
    group = a.get("/api/groups").json()[0]
    group_url = "/api/groups/" + group["id"]
    assert b.get("/api/groups").json() == []
    assert b.post(group_url + "/edit", json={"name": "B"}).status_code == 404
    assert b.post(group_url + "/delete").status_code == 404
    assert b.post(url + "/edit", json=data).status_code == 404
    assert b.post(url + "/delete").status_code == 404
    assert b.post(url + "/pin", json={"pinned": True}).status_code == 404
    assert a.post("/api/groups", json={"name": "A"}).status_code == 409
    assert a.post("/api/groups", json={"name": "B"}).status_code == 201
    assert a.post(group_url + "/edit", json={"name": "B"}).status_code == 409
    assert a.post(group_url + "/edit", json={"name": "C"}).is_success
    assert a.get("/api/nodes").json()[0]["group_name"] == "C"
    assert a.post(group_url + "/delete").is_success
    assert a.get("/api/nodes").json()[0]["group_name"] == ""
    assert a.post(url + "/edit", json={**data, "ip": "bad"}).status_code == 422
    assert a.post(url + "/edit", json={"name": "Updated", "ip": "2001:db8::1"}).is_success
    assert a.post(url + "/pin", json={"pinned": True}).is_success
    row = a.get("/api/nodes").json()[0]
    assert row["pinned"] and row["ip"] == "2001:db8::1" and row["token_active"]
    assert a.post(url + "/delete").is_success
    assert not a.get("/api/nodes").json()
    with connect() as db:
        assert not redeem(db, result["id"], result["token"].split(".")[1])
