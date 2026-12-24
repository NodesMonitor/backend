from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

VERSION = r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}"


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    component: Literal["agent", "helper"]
    version: str = Field(pattern=f"^{VERSION}$")
