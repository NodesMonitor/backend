from uuid import UUID

from fastapi import APIRouter, Depends

from app.modules.auth.router import user
from app.modules.checks import service as tcp
from app.modules.checks.schemas import Settings
from app.modules.nodes import service
from app.modules.nodes.schemas import Node, Pin

router = APIRouter(prefix="/api/nodes")


@router.get("")
def list_nodes(account=Depends(user)):
    return service.list_nodes(account)


@router.post("/{node}/tcp")
def configure_tcp(node: UUID, data: Settings, account=Depends(user)):
    return tcp.configure(node, data, account["project_id"])


@router.post("", status_code=201)
def create(data: Node, account=Depends(user)):
    return service.create(data, account)


@router.post("/{node}/edit")
def edit(node: UUID, data: Node, account=Depends(user)):
    return service.edit(node, data, account)


@router.post("/{node}/pin")
def pin(node: UUID, data: Pin, account=Depends(user)):
    return service.pin(node, data, account)


@router.post("/{node}/delete")
def delete(node: UUID, account=Depends(user)):
    return service.delete(node, account)


@router.post("/{node}/token")
def reissue(node: UUID, account=Depends(user)):
    return service.reissue(node, account)


@router.post("/{node}/revoke")
def revoke(node: UUID, token_only: bool = False, account=Depends(user)):
    return service.revoke(node, token_only, account)


@router.post("/{node}/rotate")
def rotate(node: UUID, account=Depends(user)):
    return service.rotate(node, account)


@router.post("/{node}/reconnect")
def reconnect(node: UUID, account=Depends(user)):
    return service.reconnect(node, account)


@router.post("/{node}/cancel-rotation")
def cancel_rotation(node: UUID, account=Depends(user)):
    return service.cancel_rotation(node, account)


@router.post("/{node}/uninstall")
def uninstall(node: UUID, account=Depends(user)):
    return service.maintenance(node, account)


@router.post("/{node}/upgrade-apps")
def upgrade_apps(node: UUID, account=Depends(user)):
    return service.maintenance(node, account, upgrade=True)


@router.post("/{node}/enable-updates")
def enable_updates(node: UUID, account=Depends(user)):
    return service.maintenance(node, account, enable_updates=True)
