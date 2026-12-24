import secrets
from pathlib import Path

import grpc

from app.modules.configuration import service
from backend.v1 import configuration_pb2_grpc


class Configuration(configuration_pb2_grpc.ConfigurationServicer):
    def __init__(self, token: bytes):
        if len(token) < 32:
            raise ValueError("Invalid control credential")
        self._token = token

    def Read(self, request, context):
        tokens = [value for key, value in context.invocation_metadata() if key == "nm-control-bin"]
        if len(tokens) != 1 or not secrets.compare_digest(tokens[0], self._token):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid service credential")
        return service.read(request.revision)


def register(server):
    path = Path("/run/secrets/control")
    # Keep the existing Access service available during a rolling upgrade.
    if path.exists():
        configuration_pb2_grpc.add_ConfigurationServicer_to_server(
            Configuration(path.read_bytes().strip()), server
        )
