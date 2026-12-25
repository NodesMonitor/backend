from concurrent.futures import ThreadPoolExecutor

import grpc
from google.protobuf.empty_pb2 import Empty

from app.integrations import configuration
from app.modules.applications import service as applications
from app.modules.nodes import access
from app.modules.updates.service import exchange
from backend.v1 import access_pb2_grpc
from backend.v1.access_pb2 import Fleet


def node_id(request, context):
    try:
        return access.parse_node(request.node_id)
    except access.InvalidNodeID:
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid node id")


class Access(access_pb2_grpc.AccessServicer):
    def ExchangeApplication(self, request, context):
        try:
            result = applications.exchange(request)
        except access.InvalidNodeID:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid node id")
        if result is None:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid credential")
        return result

    def ExchangeUpdate(self, request, context):
        try:
            result = exchange(request)
        except access.InvalidNodeID:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid node id")
        if result is None:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid credential")
        return result

    def ListNodes(self, request, context):
        nodes = access.fleet(request.session)
        if nodes is None:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid session")
        return Fleet(node_ids=[str(node) for node in nodes])

    def Register(self, request, context):
        credential = access.redeem(node_id(request, context), request.token)
        if credential is None:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid token")
        return credential

    def CheckAgent(self, request, context):
        if not access.agent_authorized(node_id(request, context), request.key):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid credential")
        return Empty()

    def CheckUser(self, request, context):
        try:
            allowed = access.user_authorized(request.session, request.node_id)
        except access.InvalidNodeID:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "invalid node id")
        if not allowed:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "access denied")
        return Empty()


def serve():
    server = grpc.server(ThreadPoolExecutor(max_workers=8))
    access_pb2_grpc.add_AccessServicer_to_server(Access(), server)
    configuration.register(server)
    server.add_insecure_port("0.0.0.0:9000")
    server.start()
    return server
