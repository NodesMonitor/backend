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
    assert b.get("/api/incidents").json() == []
    persist(closed)
    persist(opened)
    persist(closed)
    assert a.get("/api/incidents?active=true").json() == []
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
