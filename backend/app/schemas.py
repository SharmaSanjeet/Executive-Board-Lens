import enum
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.models import Role


class LoginToken(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12)
    full_name: str = ""
    role: Role


class UserOut(BaseModel):
    id: str
    email: str
    full_name: str
    role: Role
    is_active: bool

    model_config = {"from_attributes": True}


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    created_at: datetime

    model_config = {"from_attributes": True}
