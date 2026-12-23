import logging
from threading import Event as Stop
from threading import Thread
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import AwareDatetime, BaseModel, ValidationError
from redis import Redis
from redis.exceptions import ResponseError

from app.database.pool import connect
from notifications import enqueue

STREAM = "nm:availability"
GROUP = "incidents"
CONSUMER = "backend"
logger = logging.getLogger(__name__)


class Transition(BaseModel):
    event_id: UUID
    incident_id: UUID
    node_id: UUID
    source: Literal["heartbeat", "tcp", "cpu", "ram", "disk"]
    reading: float | None = None
    threshold: int | None = None
    hold_minutes: int | None = None
    target: str
    action: Literal["open", "recovered", "disabled"]
    effective: AwareDatetime
    detected: AwareDatetime


def persist(event: Transition):
    with connect() as db:
        if not db.execute("""
            INSERT INTO processed_events(event_id) VALUES (%s)
            ON CONFLICT DO NOTHING RETURNING event_id
        """, (event.event_id,)).fetchone():
            return
        node = db.execute("SELECT name,project_id FROM nodes WHERE id=%s FOR KEY SHARE",
                          (event.node_id,)).fetchone()
        if not node:
            return
        if event.action == "open":
            db.execute("""
                INSERT INTO incidents(id,node_id,source,target,started_at,detected_at,
                                      reading,threshold,hold_minutes)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """, (event.incident_id, event.node_id, event.source, event.target,
                  event.effective, event.detected, event.reading, event.threshold, event.hold_minutes))
        else:
            updated = db.execute("""
                UPDATE incidents SET ended_at=%s,resolution=%s
                WHERE id=%s AND node_id=%s AND source=%s AND ended_at IS NULL
            """, (event.effective, event.action, event.incident_id, event.node_id, event.source))
            if not updated.rowcount:
                return
        enqueue(db, event, node)


def consume(client, stop):
    # A stable consumer name lets a replacement process drain its pending list first.
    try:
        client.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise
    while not stop.is_set():
        rows = client.xreadgroup(GROUP, CONSUMER, {STREAM: "0"}, count=64)
        if not rows or not rows[0][1]:
            rows = client.xreadgroup(GROUP, CONSUMER, {STREAM: ">"}, count=64, block=1000)
        for _, messages in rows:
            for mid, fields in messages:
                if fields:
                    try:
                        persist(Transition.model_validate(fields))
                    except ValidationError:
                        logger.warning("Invalid availability event")
                with client.pipeline() as ack:
                    ack.xack(STREAM, GROUP, mid).xdel(STREAM, mid).execute()


def run(stop):
    with Redis(host="redis", decode_responses=True, socket_connect_timeout=2, socket_timeout=3) as client:
        while not stop.is_set():
            try:
                consume(client, stop)
            except Exception:
                logger.warning("Availability consumer interrupted, retrying")
                stop.wait(2)


def start():
    stop = Stop()
    thread = Thread(target=run, args=(stop,), daemon=True)
    thread.start()
    return stop, thread


def routes(user):
    router = APIRouter()

    @router.get("/api/incidents/active-count")
    def active_count(account=Depends(user)):
        with connect() as db:
            return db.execute("""
                SELECT count(*) AS total FROM incidents i JOIN nodes n ON n.id=i.node_id
                WHERE n.project_id=%s AND i.ended_at IS NULL
            """, (account["project_id"],)).fetchone()

    @router.get("/api/incidents")
    def incidents(account=Depends(user), active: bool = False, offset: int = Query(0, ge=0),
                  limit: int = Query(50, ge=1, le=100)):
        with connect() as db:
            return db.execute("""
                SELECT i.*,n.name FROM incidents i JOIN nodes n ON n.id=i.node_id
                WHERE n.project_id=%s AND (NOT %s OR i.ended_at IS NULL)
                ORDER BY (i.ended_at IS NULL) DESC,coalesce(i.ended_at,i.detected_at) DESC,i.id
                LIMIT %s OFFSET %s
            """, (account["project_id"], active, limit, offset)).fetchall()

    return router
