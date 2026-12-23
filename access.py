import secrets
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

import grpc
from google.protobuf.empty_pb2 import Empty

from app.core.security import digest
from app.database.pool import connect
from app.modules.auth.sessions import current_user
from backend.v1 import access_pb2_grpc
from backend.v1.access_pb2 import Fleet
from common.v1.identity_pb2 import Credential
from updates import exchange


def redeem(db, node, token):
    key = secrets.token_urlsafe(32)
    result = db.execute("""
        UPDATE nodes SET token_digest=NULL, token_expires=NULL,
          enrolled_at=now(), key_digest=%s
        WHERE id=%s AND token_digest=%s AND token_expires>clock_timestamp()
          AND key_digest IS NULL
        RETURNING id
    """, (digest(key), node, digest(token))).fetchone()
    if result:
        return Credential(node_id=str(node), key=key)


def node_id(request, context):
    try:
        return UUID(request.node_id)
    except ValueError:
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid node id")


class Access(access_pb2_grpc.AccessServicer):
    def ExchangeUpdate(self, request, context):
        node_id(request.credential, context)
        with connect() as db:
            result = exchange(db, request)
            if result is None:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid credential")
            return result

    def ListNodes(self, request, context):
        with connect() as db:
            account = current_user(db, request.session)
            if not account:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid session")
            rows = db.execute("SELECT id FROM nodes WHERE project_id=%s",
                              (account["project_id"],))
            return Fleet(node_ids=[str(row["id"]) for row in rows])

    def Register(self, request, context):
        node = node_id(request, context)
        with connect() as db:
            credential = redeem(db, node, request.token)
            if credential:
                return credential
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid token")

    def CheckAgent(self, request, context):
        with connect() as db:
            if db.execute("SELECT 1 FROM nodes WHERE id=%s AND key_digest=%s",
                          (node_id(request, context), digest(request.key))).fetchone():
                return Empty()
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid credential")

    def CheckUser(self, request, context):
        with connect() as db:
            account = current_user(db, request.session)
            if account and db.execute("SELECT 1 FROM nodes WHERE id=%s AND project_id=%s",
                                      (node_id(request, context), account["project_id"])).fetchone():
                return Empty()
        context.abort(grpc.StatusCode.PERMISSION_DENIED, "access denied")


def serve():
    server = grpc.server(ThreadPoolExecutor(max_workers=8))
    access_pb2_grpc.add_AccessServicer_to_server(Access(), server)
    server.add_insecure_port("0.0.0.0:9000")
    server.start()
    return server
