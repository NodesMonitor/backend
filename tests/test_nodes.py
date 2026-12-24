"""Запускать только с отдельной тестовой базой."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from app.database.pool import connect
from app.integrations.access import redeem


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

    from app.modules.nodes import installer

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
