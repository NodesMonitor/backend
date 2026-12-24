import logging
from threading import Event as Stop
from threading import Thread

from pydantic import ValidationError
from redis import Redis
from redis.exceptions import ResponseError

from app.modules.incidents.schemas import Transition
from app.modules.incidents.service import persist

STREAM = "nm:availability"
GROUP = "incidents"
CONSUMER = "backend"
logger = logging.getLogger(__name__)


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
    with Redis(
        host="redis", decode_responses=True, socket_connect_timeout=2, socket_timeout=3
    ) as client:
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
