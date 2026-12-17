import uuid
from datetime import datetime
from pydantic import BaseModel, EmailStr, Field

from app.models.auth import Role


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    role: Role = Role.VIEWER


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1)


class UserResponse(BaseModel):
    id: uuid.UUID
    email: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    scopes: list[str] | None = None
    rate_limit_requests: int | None = Field(default=None, ge=1, le=10000)
    rate_limit_window_seconds: int | None = Field(default=None, ge=1, le=86400)


class ApiKeyInfo(BaseModel):
    id: uuid.UUID
    name: str
    key_prefix: str
    scopes: list[str]
    rate_limit_requests: int
    rate_limit_window_seconds: int
    is_active: bool
    revoked_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ApiKeyCreatedResponse(ApiKeyInfo):
    api_key: str


class AuthorizeRequest(BaseModel):
    required_role: Role = Role.VIEWER
    required_scopes: list[str] = Field(default_factory=list)


class AuthorizeResponse(BaseModel):
    allowed: bool
    reason: str | None = None
    user_id: uuid.UUID
    email: str
    role: str
    auth_type: str
    scopes: list[str]
    rate_limit_remaining: int