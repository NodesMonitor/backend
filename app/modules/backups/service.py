import json
from socket import AF_UNIX, socket
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from app.core.errors import ServiceError

SOCKET = "/run/nm-maintenance/control.sock"


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["verify", "cleanup", "create"]
    id: str | None = Field(default=None, pattern=r"^[a-f0-9]{12}$")
    confirmed: StrictBool = False

    @model_validator(mode="after")
    def check(self):
        if self.action == "verify":
            if not self.id:
                raise ValueError("Missing backup id")
        elif self.id is not None or not self.confirmed:
            raise ValueError("Confirmation required")
        return self


def maintenance(account, request=None):
    # The installer provisions a single, immutable admin login.
    if account["login"] != "admin":
        if request is None:
            return {"enabled": False}
        raise ServiceError(403, "Требуется администратор панели")
    command = request.model_dump(exclude_none=True) if request else {"action": "list"}
    try:
        with socket(AF_UNIX) as client:
            client.settimeout(5)
            client.connect(SOCKET)
            client.sendall(json.dumps(command).encode() + b"\n")
            with client.makefile("rb") as stream:
                result = json.loads(stream.readline(256 * 1024))
    except (OSError, ValueError):
        raise ServiceError(503, "Служба резервных копий недоступна") from None
    if result.get("error"):
        raise ServiceError(409, result["error"])
    return result
