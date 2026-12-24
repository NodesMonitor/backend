from fastapi import APIRouter, Depends, Query

from app.modules.auth.router import user
from app.modules.notifications import service
from app.modules.notifications.schemas import Channel

router = APIRouter(prefix="/api/notifications")


@router.get("")
def settings(account=Depends(user)):
    return service.settings(account)


@router.post("")
def configure(data: Channel, account=Depends(user)):
    return service.configure(data, account)


@router.post("/remove")
def remove(account=Depends(user)):
    return service.remove(account)


@router.post("/test", status_code=202)
def test(account=Depends(user)):
    return service.test(account)


@router.get("/history")
def history(account=Depends(user), offset: int = Query(0, ge=0)):
    return service.history(account, offset)
