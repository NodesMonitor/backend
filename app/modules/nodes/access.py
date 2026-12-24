import secrets
from uuid import UUID

from app.core.security import digest
from app.database.pool import connect
from app.modules.auth.sessions import current_user
from app.modules.nodes import repository
from common.v1.identity_pb2 import Credential


class InvalidNodeID(ValueError):
    pass


def parse_node(value: str) -> UUID:
    try:
        return UUID(value)
    except ValueError as exc:
        raise InvalidNodeID from exc


def redeem(node: UUID | str, token: str) -> Credential | None:
    key = secrets.token_urlsafe(32)
    with connect() as db:
        if repository.redeem(db, digest(key), node, digest(token)):
            return Credential(node_id=str(node), key=key)
    return None


def fleet(session: str) -> list[UUID] | None:
    with connect() as db:
        account = current_user(db, session)
        if not account:
            return None
        return [row["id"] for row in repository.node_ids(db, account["project_id"])]


def agent_authorized(node: UUID, key: str) -> bool:
    with connect() as db:
        return bool(repository.agent_authorized(db, node, digest(key)))


def user_authorized(session: str, node_id: str) -> bool:
    with connect() as db:
        account = current_user(db, session)
        if not account:
            return False
        # Preserve the denial for an invalid session even if the ID is malformed.
        return bool(repository.user_authorized(db, parse_node(node_id), account["project_id"]))
