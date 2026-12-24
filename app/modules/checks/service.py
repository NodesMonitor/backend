import os
from ipaddress import ip_address
from uuid import UUID

from app.core.errors import ServiceError
from app.database.pool import connect
from app.modules.checks import repository
from app.modules.checks.schemas import Settings


def public(host):
    try:
        ip = ip_address(host)
    except ValueError:
        return False
    return (
        str(ip) == host
        and ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and "%" not in host
        and (ip.version == 4 or ip.packed[0] >> 5 == 1)
    )


def peer_address(peer):
    if os.getenv("TCP_PEER_FROM_NGINX") == "1" and peer and public(peer):
        return peer
    return ""


def allowed(target, peer=""):
    try:
        host, port = target.rsplit(":", 1)
        host = host.removeprefix("[").removesuffix("]")
        if not public(host) or not 1 <= int(port) <= 65535 or target != endpoint(host, int(port)):
            return False
    except ValueError:
        return False
    return host == peer_address(peer) or target in os.getenv("TCP_TARGETS", "").split(",")


def endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def configure(node: UUID, data: Settings, project):
    with connect() as db:
        row = repository.lock_settings(db, node, project)
        if not row:
            raise ServiceError(404, "Сервер не найден")
        targets = []
        if data.enabled:
            if (
                not data.ports
                or len(set(data.ports)) != len(data.ports)
                or data.interval not in (30, 60, 120, 300)
            ):
                raise ServiceError(422, "Проверьте интервал и укажите от 1 до 5 разных портов")
            targets = [endpoint(data.host, port) for port in data.ports]
            if not all(allowed(target, row["peer"]) for target in targets):
                raise ServiceError(
                    422,
                    "Выберите публичный IP подключения агента или разрешённую администратором цель",
                )
        repository.save_checks(db, node, targets, data)
    return {"ok": True}
