from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

VERSION = r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}"


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    component: Literal["agent", "helper"]
    version: str = Field(pattern=f"^{VERSION}$")


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: UUID
    version: str = Field(pattern=f"^{VERSION}$")


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    targets: list[Target] = Field(min_length=1, max_length=100)
