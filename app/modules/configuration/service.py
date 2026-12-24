from hashlib import sha256

from app.database.pool import connect
from app.modules.configuration import repository
from backend.v1.configuration_pb2 import ConfigurationReply, Snapshot


def read(revision: bytes) -> ConfigurationReply:
    with connect() as db:
        nodes, rules = repository.read_snapshot(db)
    snapshot = Snapshot(nodes=nodes, rules=rules)
    current = sha256(snapshot.SerializeToString(deterministic=True)).digest()
    if current == revision:
        return ConfigurationReply(revision=current)
    return ConfigurationReply(revision=current, snapshot=snapshot)
