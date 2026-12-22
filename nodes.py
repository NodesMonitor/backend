import os
import secrets
from uuid import UUID

from fastapi import APIRouter, HTTPException, Depends
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from store import connect, digest


class Node(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, str_max_length=100)
    name: str = Field(min_length=1, max_length=80)
    group_name: str = ""
    country: str = ""
    provider: str = ""
    tcp_target: str = Field(default="", max_length=260)


def issue(db, project, node):
    token = secrets.token_urlsafe(32)
    result = db.execute("""
        UPDATE nodes SET token_digest=%s, token_expires=now()+interval '15 minutes'
        WHERE id=%s AND project_id=%s AND key_digest IS NULL
        RETURNING id, token_expires
    """, (digest(token), node, project)).fetchone()
    if not result:
        raise HTTPException(404, "Сервер недоступен или уже подключён")
    return {**result, "token": f"{node}.{token}", "endpoint": os.environ["AGENT_ENDPOINT"]}


def routes(user):
    router = APIRouter(prefix="/api/nodes")

    @router.get("")
    def list_nodes(account=Depends(user)):
        with connect() as db:
            return db.execute("""
                SELECT id, name, group_name, country, provider, tcp_target, enrolled_at,
                       token_expires>now() AS token_active
                FROM nodes WHERE project_id=%s ORDER BY created_at DESC
            """, (account["project_id"],)).fetchall()

    @router.post("", status_code=201)
    def create(data: Node, account=Depends(user)):
        project = account["project_id"]
        with connect() as db:
            try:
                row = db.execute("""
                    INSERT INTO nodes(project_id,name,group_name,country,provider,tcp_target)
                    VALUES (%s,%s,%s,%s,%s,%s) RETURNING id
                """, (project, data.name, data.group_name, data.country,
                      data.provider, data.tcp_target)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, "Сервер с таким именем уже есть") from None
            return issue(db, project, row["id"])

    @router.post("/{node}/token")
    def reissue(node: UUID, account=Depends(user)):
        with connect() as db:
            return issue(db, account["project_id"], node)

    @router.post("/{node}/revoke")
    def revoke(node: UUID, account=Depends(user)):
        with connect() as db:
            if not db.execute("""
                UPDATE nodes SET key_digest=NULL, token_digest=NULL, token_expires=NULL, enrolled_at=NULL
                WHERE id=%s AND project_id=%s RETURNING id
            """, (node, account["project_id"])).fetchone():
                raise HTTPException(404, "Сервер недоступен")
        return {"ok": True}

    return router
