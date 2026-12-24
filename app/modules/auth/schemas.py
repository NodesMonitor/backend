from pydantic import BaseModel, Field


class Login(BaseModel):
    login: str = Field(max_length=80)
    password: str = Field(max_length=256)


class PasswordChange(BaseModel):
    current: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=12, max_length=256)


class ProjectName(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[^\x00-\x1f\x7f]+$")
