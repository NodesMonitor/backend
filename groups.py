from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from app.database.pool import connect


class Group(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=100)


def routes(user):
    router = APIRouter(prefix="/api/groups")

    @router.get("")
    def groups(account=Depends(user)):
        with connect() as db:
            return db.execute("SELECT id,name FROM node_groups WHERE project_id=%s ORDER BY name",
                              (account["project_id"],)).fetchall()

    @router.post("", status_code=201)
    def create(data: Group, account=Depends(user)):
        with connect() as db:
            row = db.execute("""
                INSERT INTO node_groups(project_id,name) VALUES (%s,%s)
                ON CONFLICT DO NOTHING RETURNING id,name
            """, (account["project_id"], data.name)).fetchone()
            if not row:
                raise HTTPException(409, "Группа с таким именем уже есть")
            return row

    @router.post("/{group}/edit")
    def rename(group: UUID, data: Group, account=Depends(user)):
        with connect() as db:
            try:
                row = db.execute("""
                    UPDATE node_groups SET name=%s WHERE id=%s AND project_id=%s RETURNING id,name
                """, (data.name, group, account["project_id"])).fetchone()
            except UniqueViolation:
                raise HTTPException(409, "Группа с таким именем уже есть") from None
            if not row:
                raise HTTPException(404, "Группа недоступна")
            return row

    @router.post("/{group}/delete")
    def delete(group: UUID, account=Depends(user)):
        with connect() as db:
            if not db.execute("DELETE FROM node_groups WHERE id=%s AND project_id=%s RETURNING id",
                              (group, account["project_id"])).fetchone():
                raise HTTPException(404, "Группа недоступна")
        return {"ok": True}

    return router
