from fastapi import APIRouter, Depends, Query

from app.modules.auth.router import user
from app.modules.incidents import service

router = APIRouter()


@router.get("/api/incidents/active-count")
def active_count(account=Depends(user)):
    return service.active_count(account)


@router.get("/api/incidents")
def incidents(
    account=Depends(user),
    active: bool = False,
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
):
    return service.incidents(account, active, offset, limit)
