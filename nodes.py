import os
from ipaddress import ip_address
import secrets
from uuid import UUID

from fastapi import APIRouter, HTTPException, Depends
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from store import connect, digest
from installer import commands


class Node(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, str_max_length=100)
    name: str = Field(min_length=1, max_length=80)
    group_name: str = ""
    country: str = ""
    provider: str = ""
    tcp_target: str = Field(default="", max_length=260)
    ip: IPvAnyAddress | None = None

    def values(self, db, project):
        if self.tcp_target:
            try:
                address, port = self.tcp_target.rsplit(":", 1)
                ip = ip_address(address.removeprefix("[").removesuffix("]"))
                canonical = f"[{ip}]:{int(port)}" if ip.version == 6 else f"{ip}:{int(port)}"
                if (not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in address
                        or not 1 <= int(port) <= 65535 or canonical != self.tcp_target
                        or canonical not in os.getenv("TCP_TARGETS", "").split(",")):
                    raise ValueError
            except ValueError:
                raise HTTPException(422, "Укажите разрешённый администратором публичный IP и порт TCP") from None
        if self.group_name:
            db.execute("""
                INSERT INTO node_groups(project_id,name) VALUES (%s,%s)
                ON CONFLICT DO NOTHING
            """, (project, self.group_name))
        return (self.name, self.group_name or None, self.country, self.provider,
                self.tcp_target, self.ip)


class Pin(BaseModel):
    pinned: bool


def issue(db, project, node):
    token = secrets.token_urlsafe(32)
    result = db.execute("""
        UPDATE nodes SET token_digest=%s, token_expires=now()+interval '15 minutes'
        WHERE id=%s AND project_id=%s AND key_digest IS NULL
        RETURNING id, name, token_expires
    """, (digest(token), node, project)).fetchone()
    if not result:
        raise HTTPException(404, "Сервер недоступен или уже подключён")
    endpoint = os.environ["AGENT_ENDPOINT"]
    value = f"{node}.{token}"
    return {**result, "token": value, "endpoint": endpoint, **commands(endpoint, value)}


def routes(user):
    router = APIRouter(prefix="/api/nodes")

    @router.get("")
    def list_nodes(account=Depends(user)):
        with connect() as db:
            return db.execute("""
                SELECT n.id, name, coalesce(group_name,'') AS group_name, country, provider,
                       host(ip) AS ip, tcp_target, enrolled_at, p.node_id IS NOT NULL AS pinned,
                       coalesce(token_expires>now(),false) AS token_active
                FROM nodes n LEFT JOIN pins p ON p.node_id=n.id AND p.user_id=%s
                WHERE project_id=%s ORDER BY created_at DESC
            """, (account["user_id"], account["project_id"])).fetchall()

    @router.post("", status_code=201)
    def create(data: Node, account=Depends(user)):
        project = account["project_id"]
        with connect() as db:
            try:
                row = db.execute("""
                    INSERT INTO nodes(project_id,name,group_name,country,provider,tcp_target,ip)
                    VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id
                """, (project, *data.values(db, project))).fetchone()
            except UniqueViolation:
                raise HTTPException(409, "Сервер с таким именем уже есть") from None
            return issue(db, project, row["id"])

    @router.post("/{node}/edit")
    def edit(node: UUID, data: Node, account=Depends(user)):
        project = account["project_id"]
        with connect() as db:
            try:
                row = db.execute("""
                    UPDATE nodes SET name=%s,group_name=%s,country=%s,provider=%s,
                                     tcp_target=%s,ip=%s
                    WHERE id=%s AND project_id=%s RETURNING id
                """, (*data.values(db, project), node, project)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, "Сервер с таким именем уже есть") from None
            if not row:
                raise HTTPException(404, "Сервер недоступен")
            return row

    @router.post("/{node}/pin")
    def pin(node: UUID, data: Pin, account=Depends(user)):
        with connect() as db:
            if not db.execute("SELECT 1 FROM nodes WHERE id=%s AND project_id=%s FOR KEY SHARE",
                              (node, account["project_id"])).fetchone():
                raise HTTPException(404, "Сервер недоступен")
            args = (account["user_id"], node)
            if data.pinned:
                db.execute("INSERT INTO pins VALUES (%s,%s) ON CONFLICT DO NOTHING", args)
            else:
                db.execute("DELETE FROM pins WHERE user_id=%s AND node_id=%s", args)
        return data

    @router.post("/{node}/delete")
    def delete(node: UUID, account=Depends(user)):
        with connect() as db:
            if not db.execute("DELETE FROM nodes WHERE id=%s AND project_id=%s RETURNING id",
                              (node, account["project_id"])).fetchone():
                raise HTTPException(404, "Сервер недоступен")
        return {"ok": True}

    @router.post("/{node}/token")
    def reissue(node: UUID, account=Depends(user)):
        with connect() as db:
            return issue(db, account["project_id"], node)

    @router.post("/{node}/revoke")
    def revoke(node: UUID, token_only: bool = False, account=Depends(user)):
        with connect() as db:
            if not db.execute("""
                UPDATE nodes SET key_digest=NULL, token_digest=NULL, token_expires=NULL, enrolled_at=NULL
                WHERE id=%s AND project_id=%s AND (NOT %s OR key_digest IS NULL)
                RETURNING id
            """, (node, account["project_id"], token_only)).fetchone():
                raise HTTPException(404, "Сервер недоступен или токен уже использован")
            db.execute("DELETE FROM update_devices WHERE node_id=%s", (node,))
            db.execute("""UPDATE update_jobs SET stage='failed', reason='revoked',
                         finished_at=now(),changed_at=now() WHERE node_id=%s AND finished_at IS NULL""",
                       (node,))
        return {"ok": True}

    return router
