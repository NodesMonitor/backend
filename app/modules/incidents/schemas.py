from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel


class Transition(BaseModel):
    event_id: UUID
    incident_id: UUID
    node_id: UUID
    source: Literal["heartbeat", "tcp", "cpu", "ram", "disk"]
    reading: float | None = None
    threshold: int | None = None
    hold_minutes: int | None = None
    target: str
    action: Literal["open", "recovered", "disabled"]
    effective: AwareDatetime
    detected: AwareDatetime
