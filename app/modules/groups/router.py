from uuid import UUID

from fastapi import APIRouter, Depends

from app.modules.auth.router import user
from app.modules.groups import service
from app.modules.groups.schemas import Group

router = APIRouter(prefix="/api/groups")


@router.get("")
def groups(account=Depends(user)):
    return service.groups(account)


@router.post("", status_code=201)
def create(data: Group, account=Depends(user)):
    return service.create(data, account)


@router.post("/{group}/edit")
def rename(group: UUID, data: Group, account=Depends(user)):
    return service.rename(group, data, account)


@router.post("/{group}/delete")
def delete(group: UUID, account=Depends(user)):
    return service.delete(group, account)
