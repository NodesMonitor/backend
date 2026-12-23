import os
import secrets
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

import tcp
from app.core.security import digest
from app.database.pool import connect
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
        if self.tcp_target and not tcp.allowed(self.tcp_target):
            raise HTTPException(422, "Укажите разрешённую администратором цель TCP")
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
            rows = db.execute("""
                SELECT n.id, name, coalesce(group_name,'') AS group_name, country, provider,
                       host(ip) AS ip, n.tcp_target, n.enrolled_at, p.node_id IS NOT NULL AS pinned,
                       t.peer AS tcp_peer, n.tcp_extra, n.tcp_interval, n.tcp_timeout, n.tcp_failures,
                       coalesce(token_expires>now(),false) AS token_active
                FROM nodes n JOIN tcp_nodes t USING(id) LEFT JOIN pins p ON p.node_id=n.id AND p.user_id=%s
                WHERE project_id=%s ORDER BY created_at DESC
            """, (account["user_id"], account["project_id"])).fetchall()
            for row in rows:
                row["tcp_peer"] = tcp.peer_address(row["tcp_peer"])
                row["tcp_paused"] = any(not tcp.allowed(target, row["tcp_peer"])
                                        for target in [row["tcp_target"], *row["tcp_extra"]] if target)
            return rows

    @router.post("/{node}/tcp")
    def configure_tcp(node: UUID, data: tcp.Settings, account=Depends(user)):
        return tcp.configure(node, data, account["project_id"])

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
                name, group, country, provider, target, ip = data.values(db, project)
                row = db.execute("""
                    UPDATE nodes SET name=%s,group_name=%s,country=%s,provider=%s,ip=%s,
                                     tcp_extra=CASE WHEN %s AND tcp_target<>%s THEN '{}' ELSE tcp_extra END,
                                     tcp_target=CASE WHEN %s THEN %s ELSE tcp_target END
                    WHERE id=%s AND project_id=%s RETURNING id
                """, (name, group, country, provider, ip, "tcp_target" in data.model_fields_set, target,
                      "tcp_target" in data.model_fields_set, target, node, project)).fetchone()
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
                UPDATE nodes SET key_digest=NULL, token_digest=NULL, token_expires=NULL, enrolled_at=NULL,
                                 tcp_peer=NULL, tcp_seen=NULL, tcp_target='', tcp_extra='{}'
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
