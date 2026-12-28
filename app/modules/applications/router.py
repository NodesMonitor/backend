import asyncio
import json
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from app.core.errors import ServiceError
from app.modules.auth.router import user

from . import service
from .schemas import (
    AccessProfile,
    BlocklistCheck,
    BlocklistRemoval,
    Defaults,
    HostConfirmation,
    HostProfile,
    Install,
    Plan,
    WebsiteProfile,
)

router = APIRouter(prefix="/api/applications")


@router.get("")
def view(account=Depends(user)):
    return service.view(account)


@router.post("/defaults")
def defaults(data: Defaults, account=Depends(user)):
    return service.save(data, account)


@router.post("/{node}/check", status_code=201)
def check(node: UUID, data: Plan, account=Depends(user)):
    return service.submit(node, data, account)


@router.post("/{node}/install", status_code=201)
def install(node: UUID, data: Install, account=Depends(user)):
    return service.submit(node, data, account)


@router.post("/{node}/host/check", status_code=201)
def host_check(
    node: UUID, data: HostProfile | AccessProfile | WebsiteProfile, account=Depends(user)
):
    return service.submit(node, data, account)


@router.post("/{node}/host/apply", status_code=201)
def host_apply(node: UUID, data: HostConfirmation, account=Depends(user)):
    return service.submit(node, data, account)


@router.post("/{node}/blocklist/check", status_code=201)
def blocklist_check(node: UUID, data: BlocklistCheck, account=Depends(user)):
    return service.submit(node, data, account)


@router.post("/{node}/blocklist/remove", status_code=201)
def blocklist_remove(node: UUID, data: BlocklistRemoval, account=Depends(user)):
    return service.submit(node, data, account)


@router.get("/live")
async def live(request: Request, account=Depends(user)):
    # Read-only stream. Recheck session and project on every tick.
    def snapshot():
        return service.view(user(request))

    async def events():
        while not await request.is_disconnected():
            try:
                data = await run_in_threadpool(snapshot)
            except ServiceError:
                return
            yield "data: " + json.dumps(jsonable_encoder(data)) + "\n\n"
            await asyncio.sleep(1 if any(not j["finished_at"] for j in data["jobs"]) else 6)

    return StreamingResponse(
        events(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
    )
