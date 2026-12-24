import grpc
import pytest

from app.database.pool import connect
from app.integrations.access import redeem
from app.integrations.configuration import Configuration
from backend.v1.configuration_pb2 import ConfigurationRequest


def test_configuration_is_private_and_conditional(accounts, monkeypatch):
    secret = b"c" * 48

    class Context:
        values = []

        def invocation_metadata(self):
            return self.values

        def abort(self, code, detail):
            assert code == grpc.StatusCode.UNAUTHENTICATED
            raise PermissionError

    rpc, ctx = Configuration(secret), Context()

    def read(revision=b""):
        return rpc.Read(ConfigurationRequest(revision=revision), ctx)

    for values in ([], [("nm-control-bin", b"wrong")], [("nm-control-bin", secret)] * 2):
        ctx.values = values
        with pytest.raises(PermissionError):
            read()
    ctx.values = [("nm-control-bin", secret)]
    initial = read()
    assert initial.HasField("snapshot")
    assert not read(initial.revision).HasField("snapshot")
    client, _ = accounts
    node, token = client.post("/api/nodes", json={"name": "Control"}).json()["token"].split(".")
    before = read(initial.revision)
    target = next(n for n in before.snapshot.nodes if n.node_id == node)
    assert not target.HasField("enrolled_unix_us")
    with connect() as db:
        assert redeem(db, node, token)
    monkeypatch.setenv("TCP_TARGETS", "1.1.1.1:443,1.1.1.1:80")
    assert client.post(
        f"/api/nodes/{node}/tcp", json={"enabled": True, "host": "1.1.1.1", "ports": [443, 80]}
    ).is_success
    assert client.post(
        "/api/rules/ram", json={"enabled": True, "threshold": 92, "hold_minutes": 3}
    ).is_success
    after = read(before.revision)
    target = next(n for n in after.snapshot.nodes if n.node_id == node)
    assert target.enrolled_unix_us > 0 and list(target.tcp_endpoints) == [
        "1.1.1.1:443",
        "1.1.1.1:80",
    ]
    assert [(r.source, r.threshold_percent) for r in after.snapshot.rules if r.node_id == node] == [
        ("ram", 92)
    ]
    assert not read(after.revision).HasField("snapshot")
    assert client.post(f"/api/nodes/{node}/delete").is_success
    deleted = read(after.revision)
    assert deleted.HasField("snapshot") and deleted.revision == initial.revision
