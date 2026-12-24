from pydantic import BaseModel, ConfigDict, Field


class Rule(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    enabled: bool
    threshold: int = Field(ge=1, le=99)
    hold_minutes: int = Field(ge=0, le=1440)
