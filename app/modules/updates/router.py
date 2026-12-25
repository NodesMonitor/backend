from uuid import UUID

from fastapi import APIRouter, Depends

from app.modules.auth.router import user
from app.modules.updates import service
from app.modules.updates.schemas import Batch, Request

router = APIRouter(prefix="/api/updates")


@router.get("")
def list_updates(account=Depends(user)):
    return service.list_updates(account)


@router.post("/batch", status_code=201)
def batch(data: Batch, account=Depends(user)):
    return service.batch(data, account)


@router.post("/{node}", status_code=201)
def create(node: UUID, data: Request, account=Depends(user)):
    return service.create(node, data, account)
