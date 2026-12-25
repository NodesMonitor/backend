"""Запускать только с отдельной тестовой базой."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from app.modules.nodes.access import redeem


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
    credential = redeem(node, token)
    req = UpdateRequest(
        credential=credential, arch="amd64", agent_version="0.3.1", helper_version="0.3.1"
    )

    def exchange():
        return updates.exchange(req)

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


def test_bundle_and_batch(accounts, tmp_path, monkeypatch):
    from app.modules.updates import service
    from backend.v1.access_pb2 import UpdateRequest
    from common.v1.update_pb2 import UpdateResult

    monkeypatch.setattr(service, "ROOT", tmp_path)
    for component in ("agent", "helper"):
        for version in ("0.5.1", "0.10.0", "1.0.0"):
            (tmp_path / f"{component}-{version}-amd64.nmu").touch()
    (tmp_path / "agent-0.11.0-amd64.nmu").touch()
    a, b = accounts

    def connect(client, name):
        node, token = client.post("/api/nodes", json={"name": name}).json()["token"].split(".")
        req = UpdateRequest(
            credential=redeem(node, token),
            arch="amd64",
            agent_version="0.5.0",
            helper_version="0.5.0",
        )
        assert not service.exchange(req).id
        return req, dict(node_id=node, version="0.10.0")

    first, one = connect(a, "one")
    second, two = connect(a, "two")
    _, other = connect(b, "other")

    def submit(*targets):
        return a.post("/api/updates/batch", json={"targets": list(targets)})

    assert submit(one, one).status_code == 422
    assert submit(dict(one, version="0.11.0")).status_code == 409
    assert submit(one, other).status_code == 404
    assert a.get("/api/updates").json()["jobs"] == []
    assert submit(one, two).status_code == 201
    assert submit(one).status_code == 409
    helper = service.exchange(first)
    assert helper.component == "helper"
    first.result.CopyFrom(UpdateResult(id=helper.id, stage="succeeded"))
    assert not service.exchange(first).id
    first.helper_version = helper.version
    agent = service.exchange(first)
    assert agent.component == "agent" and agent.version == "0.10.0"
    assert service.exchange(first) == agent
    bad = service.exchange(second)
    second.result.CopyFrom(
        UpdateResult(id=bad.id, stage="failed", rolled_back=True, reason="timeout")
    )
    assert not service.exchange(second).id
    assert not service.exchange(second).id
    first.result.CopyFrom(
        UpdateResult(id=agent.id, stage="failed", rolled_back=True, reason="apply")
    )
    assert not service.exchange(first).id
    assert submit(one).is_success
    retry = service.exchange(first)
    assert retry.component == "agent" and retry.id != agent.id
    first.agent_version = retry.version
    first.result.CopyFrom(UpdateResult(id=retry.id, stage="succeeded"))
    assert not service.exchange(first).id
    assert submit(one).status_code == 409
    assert len(a.get("/api/updates").json()["jobs"]) == 4
