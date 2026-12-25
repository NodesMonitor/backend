import os
import secrets
from typing import Literal
from uuid import UUID

from psycopg.errors import UniqueViolation

from app.core.errors import ServiceError
from app.core.security import digest
from app.database.pool import connect
from app.modules.checks import service as tcp
from app.modules.groups.repository import ensure_group
from app.modules.nodes import repository
from app.modules.nodes.installer import commands
from app.modules.nodes.schemas import Node, Pin


def issue(db, project, node, mode: Literal["install", "rotate", "reconnect"] = "install"):
    token = secrets.token_urlsafe(32)
    # Reconnecting uses an existing installation but requires a revoked or absent key.
    result = repository.issue_token(db, digest(token), node, project, mode == "rotate")
    if not result:
        raise ServiceError(404, "Сервер недоступен или уже подключён")
    endpoint = os.environ["AGENT_ENDPOINT"]
    value = f"{node}.{token}"
    command = commands(endpoint, value, rotate=mode != "install")
    if mode == "rotate":
        result["rotation"] = True
    elif mode == "reconnect":
        result["reconnect"] = True
    return {**result, "token": value, "endpoint": endpoint, **command}


def list_nodes(account):
    with connect() as db:
        rows = repository.list_nodes(db, account["user_id"], account["project_id"])
    for row in rows:
        row["tcp_peer"] = tcp.peer_address(row["tcp_peer"])
        row["tcp_paused"] = any(
            not tcp.allowed(target, row["tcp_peer"])
            for target in [row["tcp_target"], *row["tcp_extra"]]
            if target
        )
    return rows


def prepare(db, project, data):
    if data.tcp_target and not tcp.allowed(data.tcp_target):
        raise ServiceError(422, "Укажите разрешённую администратором цель TCP")
    if data.group_name:
        ensure_group(db, project, data.group_name)


def create(data: Node, account):
    project = account["project_id"]
    with connect() as db:
        try:
            prepare(db, project, data)
            row = repository.insert_node(db, project, data)
        except UniqueViolation:
            raise ServiceError(409, "Сервер с таким именем уже есть") from None
        return issue(db, project, row["id"])


def edit(node: UUID, data: Node, account):
    project = account["project_id"]
    with connect() as db:
        try:
            prepare(db, project, data)
            row = repository.update_node(
                db, node, project, data, "tcp_target" in data.model_fields_set
            )
        except UniqueViolation:
            raise ServiceError(409, "Сервер с таким именем уже есть") from None
        if not row:
            raise ServiceError(404, "Сервер недоступен")
        return row


def pin(node: UUID, data: Pin, account):
    with connect() as db:
        if not repository.lock_node(db, node, account["project_id"]):
            raise ServiceError(404, "Сервер недоступен")
        if data.pinned:
            repository.pin(db, account["user_id"], node)
        else:
            repository.unpin(db, account["user_id"], node)
    return data


def delete(node: UUID, account):
    with connect() as db:
        if not repository.delete(db, node, account["project_id"]):
            raise ServiceError(404, "Сервер недоступен")
    return {"ok": True}


def reissue(node: UUID, account):
    with connect() as db:
        return issue(db, account["project_id"], node)


def revoke(node: UUID, token_only: bool, account):
    with connect() as db:
        if not repository.revoke(db, node, account["project_id"], token_only):
            raise ServiceError(404, "Сервер недоступен или токен уже использован")
        repository.remove_device(db, node)
        repository.cancel_updates(db, node)
    return {"ok": True}


def rotate(node, account):
    with connect() as db:
        return issue(db, account["project_id"], node, "rotate")


def reconnect(node: UUID, account):
    with connect() as db:
        return issue(db, account["project_id"], node, "reconnect")


def cancel_rotation(node, account):
    with connect() as db:
        if not repository.cancel_rotation(db, node, account["project_id"]):
            raise ServiceError(404, "Нет активной замены ключа")
    return {"ok": True}


def maintenance(node, account, *, upgrade=False, enable_updates=False):
    with connect() as db:
        if not repository.user_authorized(db, node, account["project_id"]):
            raise ServiceError(404, "Сервер недоступен")
    command = commands(
        os.environ["AGENT_ENDPOINT"],
        "",
        remove=node,
        upgrade=upgrade,
        enable_updates=enable_updates,
    )
    if not command:
        raise ServiceError(409, "Обновите установочный комплект панели")
    return command
