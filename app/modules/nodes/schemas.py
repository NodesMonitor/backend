from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress


class Node(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, str_max_length=100)
    name: str = Field(min_length=1, max_length=80)
    group_name: str = ""
    country: str = ""
    provider: str = ""
    tcp_target: str = Field(default="", max_length=260)
    ip: IPvAnyAddress | None = None


class Pin(BaseModel):
    pinned: bool
