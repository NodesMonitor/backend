"""Запускать только с отдельной тестовой базой."""

from uuid import uuid4

import pytest

from app.core.security import digest
from app.database.pool import connect
from app.integrations.access import Access
from backend.v1.access_pb2 import FleetRequest, UserRequest
from common.v1.identity_pb2 import Credential, Enrollment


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
            return db.execute(
                "SELECT backend.agent_authorized(%s, %s) AS ok", (node, digest(candidate))
            ).fetchone()["ok"]

    assert fallback(credential.key)
    assert not fallback(str(uuid4()))
    with connect() as db:
        assert not db.execute(
            "SELECT has_table_privilege('monitoring', 'backend.nodes', 'SELECT') AS ok"
        ).fetchone()["ok"]
        assert db.execute(
            "SELECT has_function_privilege('monitoring', 'backend.agent_authorized(uuid,bytea)', 'EXECUTE') AS ok"
        ).fetchone()["ok"]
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
