"""Запускать только с отдельной тестовой базой."""

from app.core.security import digest
from app.database.pool import connect
from app.integrations.access import redeem


def test_tcp_consent(accounts, monkeypatch):
    a, _ = accounts
    data = {"name": "Node", "tcp_target": "1.1.1.1:443"}
    monkeypatch.delenv("TCP_TARGETS", raising=False)
    assert a.post("/api/nodes", json=data).status_code == 422
    for bad in [
        "127.0.0.1:80",
        "[::1]:443",
        "169.254.169.254:80",
        "10.0.0.1:443",
        "redis:6379",
        "1.1.1.1:0",
        "[::ffff:7f00:1]:80",
        "224.1.2.3:53",
    ]:
        monkeypatch.setenv("TCP_TARGETS", bad)
        assert a.post("/api/nodes", json={**data, "tcp_target": bad}).status_code == 422
    monkeypatch.setenv("TCP_TARGETS", data["tcp_target"])
    assert a.post("/api/nodes", json=data).is_success


def test_tcp_settings(accounts, monkeypatch):
    a, b = accounts
    monkeypatch.setenv("TCP_PEER_FROM_NGINX", "1")
    monkeypatch.delenv("TCP_TARGETS", raising=False)
    node, token = (
        a.post("/api/nodes", json={"name": "Test", "ip": "1.1.1.1"}).json()["token"].split(".")
    )
    url = f"/api/nodes/{node}/tcp"
    data = dict(enabled=True, host="1.1.1.1", ports=[443, 8443], interval=60, timeout=2, failures=3)
    assert a.post(url, json=data).status_code == 422
    with connect() as db:
        cred = redeem(db, node, token)
        db.execute("SELECT backend.observe_peer(%s,%s,%s)", (node, b"invalid", "1.1.1.1"))
    assert a.post(url, json=data).status_code == 422

    def observe(address):
        with connect() as db:
            db.execute("SELECT backend.observe_peer(%s,%s,%s)", (node, digest(cred.key), address))

    observe("1.1.1.1")
    assert b.post(url, json=data).status_code == 404
    for bad in [
        dict(ports=[]),
        dict(ports=[80, 80]),
        dict(ports=[0]),
        dict(ports=[True]),
        dict(ports=list(range(1, 7))),
        dict(host="8.8.8.8"),
        dict(host="127.0.0.1"),
        dict(interval=1),
        dict(timeout=4),
        dict(failures=0),
    ]:
        assert a.post(url, json={**data, **bad}).status_code == 422
    assert a.post(url, json=data).is_success
    assert a.post(f"/api/nodes/{node}/edit", json={"name": "Renamed"}).is_success
    row = a.get("/api/nodes").json()[0]
    assert row["tcp_target"] == "1.1.1.1:443" and row["tcp_extra"] == ["1.1.1.1:8443"]
    assert row["tcp_interval"] == 60 and not row["tcp_paused"]
    observe("10.0.0.1")
    assert a.get("/api/nodes").json()[0]["tcp_paused"]
    assert a.post(url, json=data).status_code == 422
    assert a.post(url, json={"enabled": False}).is_success
    assert a.get("/api/nodes").json()[0]["tcp_target"] == ""
