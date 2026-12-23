import re
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.core.security import digest
from app.database.pool import connect
from common.v1.update_pb2 import UpdateJob

ROOT = Path("/releases")
VERSION = r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}"
PACKAGE = re.compile(rf"(agent|helper)-({VERSION})-(amd64|arm64)\.nmu")
STAGES = ("queued", "delivered", "checking", "applying", "verifying", "rolling_back")
REASONS = {"", "untrusted", "digest", "incompatible", "download", "storage", "apply",
           "timeout", "interrupted", "rollback_failed", "busy", "invalid", "helper_unavailable"}


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    component: Literal["agent", "helper"]
    version: str = Field(pattern=f"^{VERSION}$")


def releases():
    return [dict(component=m[1], version=m[2], arch=m[3]) for f in ROOT.glob("*.nmu")
            if (m := PACKAGE.fullmatch(f.name)) and not f.is_symlink() and f.is_file()]


def exchange(db, req):
    empty = UpdateJob()
    node = UUID(req.credential.node_id)
    if not db.execute("""SELECT 1 FROM nodes WHERE id=%s AND key_digest=%s
                        AND enrolled_at IS NOT NULL FOR UPDATE""",
                      (node, digest(req.credential.key))).fetchone():
        return None
    if req.arch not in ("amd64", "arm64") or not all(
            re.fullmatch(VERSION, v) for v in (req.agent_version, req.helper_version)):
        return empty
    db.execute("""
        INSERT INTO update_devices VALUES (%s,%s,%s,%s,now())
        ON CONFLICT(node_id) DO UPDATE SET arch=excluded.arch,agent=excluded.agent,
            helper=excluded.helper,seen_at=excluded.seen_at
    """, (node, req.arch, req.agent_version, req.helper_version))
    job = db.execute("SELECT * FROM update_jobs WHERE node_id=%s AND finished_at IS NULL FOR UPDATE",
                     (node,)).fetchone()
    if not job:
        return empty
    result = req.result
    installed = req.agent_version if job["component"] == "agent" else req.helper_version
    if job["stage"] == "queued":
        db.execute("UPDATE update_jobs SET stage='delivered',changed_at=now() WHERE id=%s", (job["id"],))
    elif result.id == str(job["id"]):
        stage = result.stage
        if stage in ("succeeded", "failed") and result.reason in REASONS:
            if stage == "succeeded" and (installed != job["version"] or result.rolled_back or result.reason):
                return empty
            if result.rolled_back and installed != job["previous"]:
                return empty
            db.execute("""
                UPDATE update_jobs SET stage=%s,reason=%s,rolled_back=%s,installed=%s,
                    changed_at=now(),finished_at=now() WHERE id=%s
            """, (stage, result.reason, result.rolled_back, installed, job["id"]))
            return empty
        if stage in STAGES and STAGES.index(stage) > STAGES.index(job["stage"]):
            db.execute("UPDATE update_jobs SET stage=%s,changed_at=now() WHERE id=%s",
                       (stage, job["id"]))
    return UpdateJob(id=str(job["id"]), node_id=str(node), component=job["component"],
                     version=job["version"])


def routes(user):
    router = APIRouter(prefix="/api/updates")

    @router.get("")
    def list_updates(account=Depends(user)):
        project = account["project_id"]
        with connect() as db:
            devices = db.execute("""
                SELECT d.* FROM update_devices d JOIN nodes n ON n.id=d.node_id
                WHERE n.project_id=%s AND n.enrolled_at IS NOT NULL
            """, (project,)).fetchall()
            jobs = db.execute("""
                SELECT j.* FROM update_jobs j JOIN nodes n ON n.id=j.node_id
                WHERE n.project_id=%s ORDER BY (j.finished_at IS NULL) DESC,j.created_at DESC
            """, (project,)).fetchall()
            audit = db.execute("""
                SELECT * FROM update_audit WHERE project_id=%s ORDER BY seq DESC LIMIT 100
            """, (project,)).fetchall()
        return dict(devices=devices, jobs=jobs, audit=audit, releases=releases())

    @router.post("/{node}", status_code=201)
    def create(node: UUID, data: Request, account=Depends(user)):
        with connect() as db:
            device = db.execute("""
                SELECT d.* FROM nodes n JOIN update_devices d ON d.node_id=n.id
                WHERE n.project_id=%s AND n.id=%s AND n.enrolled_at IS NOT NULL
                AND d.seen_at>=n.enrolled_at AND d.seen_at>now()-interval '45 seconds'
                FOR UPDATE OF n
            """, (account["project_id"], node)).fetchone()
            if not device:
                raise HTTPException(404, "Обновление недоступно для этого сервера")
            if db.execute("SELECT 1 FROM update_jobs WHERE node_id=%s AND finished_at IS NULL",
                          (node,)).fetchone():
                raise HTTPException(409, "Для сервера уже запущено обновление")
            current = device[data.component]
            if (data.version.partition(".")[0] != current.partition(".")[0]
                    or tuple(map(int, data.version.split("."))) <= tuple(map(int, current.split(".")))
                    or dict(**data.model_dump(), arch=device["arch"]) not in releases()):
                raise HTTPException(422, "Выберите доступную более новую версию")
            return db.execute("""
                INSERT INTO update_jobs(node_id,component,version,previous,initiator)
                VALUES (%s,%s,%s,%s,%s) RETURNING *
            """, (node, data.component, data.version, current, account["login"])).fetchone()
    return router
