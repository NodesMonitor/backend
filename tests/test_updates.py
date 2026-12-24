"""Запускать только с отдельной тестовой базой."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from app.database.pool import connect
from app.integrations.access import redeem


def test_updates(accounts, tmp_path, monkeypatch):
    from app.modules.updates import service as updates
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
    req = UpdateRequest(
        credential=credential, arch="amd64", agent_version="0.3.1", helper_version="0.3.1"
    )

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
    assert sorted(r.status_code for r in replies) == [201, 409]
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
    assert [r["stage"] for r in history["audit"]] == ["succeeded", "delivered", "queued"]
    assert history["jobs"][0]["installed"] == "0.4.0"
    assert all(not b.get("/api/updates").json()[key] for key in ["audit", "jobs", "devices"])
    assert a.post(url, json=data).status_code == 422
    assert a.post(f"/api/nodes/{node}/revoke").is_success
    assert exchange() is None
