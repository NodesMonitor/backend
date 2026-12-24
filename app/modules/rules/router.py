from typing import Literal

from fastapi import APIRouter, Depends

from app.modules.auth.router import user
from app.modules.rules import service
from app.modules.rules.schemas import Rule

router = APIRouter(prefix="/api/rules")


@router.get("")
def rules(account=Depends(user)):
    return service.rules(account)


@router.post("/{source}")
def update(source: Literal["cpu", "ram", "disk"], rule: Rule, account=Depends(user)):
    return service.update(source, rule, account)
