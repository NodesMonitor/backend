from pydantic import BaseModel, ConfigDict, Field, SecretStr


class Channel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)
    enabled: bool
    chat_id: str = Field(pattern=r"^-?[1-9][0-9]{0,18}$")
    message_thread_id: int | None = Field(default=None, gt=0, le=2147483647)
    token: SecretStr | None = None
