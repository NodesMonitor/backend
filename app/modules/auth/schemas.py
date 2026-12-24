from pydantic import BaseModel, Field


class Login(BaseModel):
    login: str = Field(max_length=80)
    password: str = Field(max_length=256)
