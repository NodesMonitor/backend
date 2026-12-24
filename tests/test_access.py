"""Запускать только с отдельной тестовой базой."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import grpc
import pytest

from app.core.security import digest
from app.database.pool import connect
from app.integrations.access import Access
from backend.v1 import access_pb2_grpc
from backend.v1.access_pb2 import FleetRequest, UpdateRequest, UserRequest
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


def test_access_wire_contract(accounts):
    a, b = accounts
    node, token = a.post("/api/nodes", json={"name": "RPC"}).json()["token"].split(".")
    session = a.cookies["__Host-nm"]
    enrollment = Enrollment(node_id=node, token=token)
    server = grpc.server(ThreadPoolExecutor(max_workers=2))
    access_pb2_grpc.add_AccessServicer_to_server(Access(), server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()

    def rejected(call, request, status):
        with pytest.raises(grpc.RpcError) as error:
            call(request, timeout=5)
        assert error.value.code() == status

    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
            rpc = access_pb2_grpc.AccessStub(channel)
            invalid = grpc.StatusCode.INVALID_ARGUMENT
            denied = grpc.StatusCode.PERMISSION_DENIED
            expired = grpc.StatusCode.UNAUTHENTICATED
            rejected(rpc.CheckUser, UserRequest(node_id="bad"), denied)
            rejected(rpc.CheckUser, UserRequest(session=session, node_id="bad"), invalid)
            rejected(
                rpc.CheckUser, UserRequest(session=b.cookies["__Host-nm"], node_id=node), denied
            )
            rejected(rpc.Register, Enrollment(node_id="bad", token=token), invalid)
            rejected(rpc.CheckAgent, Credential(node_id="bad"), invalid)
            rejected(rpc.ExchangeUpdate, UpdateRequest(), invalid)
            rejected(rpc.ListNodes, FleetRequest(), expired)
            assert list(rpc.ListNodes(FleetRequest(session=session), timeout=5).node_ids) == [node]
            credential = rpc.Register(enrollment, timeout=5)
            rejected(rpc.Register, enrollment, expired)
            rpc.CheckAgent(credential, timeout=5)
            update = UpdateRequest(credential=credential)
            assert not rpc.ExchangeUpdate(update, timeout=5).id
            assert a.post(f"/api/nodes/{node}/revoke").is_success
            rejected(rpc.CheckAgent, credential, expired)
            rejected(rpc.ExchangeUpdate, update, expired)
    finally:
        server.stop(0).wait()
