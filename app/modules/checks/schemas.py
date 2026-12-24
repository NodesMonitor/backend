from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    host: str = Field(default="", max_length=45)
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(default_factory=list, max_length=5)
    interval: int = 30
    timeout: int = Field(default=3, ge=1, le=3)
    failures: int = Field(default=3, ge=1, le=5)
