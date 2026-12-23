import os
from ipaddress import ip_address
from typing import Annotated
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.database.pool import connect


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    host: str = Field(default="", max_length=45)
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(default_factory=list, max_length=5)
    interval: int = 30
    timeout: int = Field(default=3, ge=1, le=3)
    failures: int = Field(default=3, ge=1, le=5)


def public(host):
    try:
        ip = ip_address(host)
    except ValueError:
        return False
    return (str(ip) == host and ip.is_global and not ip.is_multicast and not ip.is_reserved
            and "%" not in host and (ip.version == 4 or ip.packed[0] >> 5 == 1))


def peer_address(peer):
    if os.getenv("TCP_PEER_FROM_NGINX") == "1" and peer and public(peer):
        return peer
    return ""


def allowed(target, peer=""):
    try:
        host, port = target.rsplit(":", 1)
        host = host.removeprefix("[").removesuffix("]")
        if (not public(host) or not 1 <= int(port) <= 65535
                or target != endpoint(host, int(port))):
            return False
    except ValueError:
        return False
    return host == peer_address(peer) or target in os.getenv("TCP_TARGETS", "").split(",")


def endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def configure(node: UUID, data: Settings, project):
    with connect() as db:
        row = db.execute("""
            SELECT t.peer FROM nodes n JOIN tcp_nodes t USING(id)
            WHERE n.id=%s AND n.project_id=%s FOR UPDATE OF n
        """, (node, project)).fetchone()
        if not row:
            raise HTTPException(404, "Сервер не найден")
        targets = []
        if data.enabled:
            if (not data.ports or len(set(data.ports)) != len(data.ports)
                    or data.interval not in (30, 60, 120, 300)):
                raise HTTPException(422, "Проверьте интервал и укажите от 1 до 5 разных портов")
            targets = [endpoint(data.host, port) for port in data.ports]
            if not all(allowed(target, row["peer"]) for target in targets):
                raise HTTPException(422, "Выберите публичный IP подключения агента или разрешённую администратором цель")
        db.execute("""
            UPDATE nodes SET tcp_target=%s, tcp_extra=%s, tcp_interval=%s,
                             tcp_timeout=%s, tcp_failures=%s WHERE id=%s
        """, (targets[0] if targets else "", targets[1:], data.interval, data.timeout, data.failures, node))
    return {"ok": True}
