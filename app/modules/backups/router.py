from fastapi import APIRouter, Depends

from app.modules.auth.router import user

from .service import Action, maintenance

router = APIRouter(prefix="/api/backups")


@router.get("")
def backups(account=Depends(user)):
    return maintenance(account)


@router.post("", status_code=202)
def schedule(data: Action, account=Depends(user)):
    return maintenance(account, data)
