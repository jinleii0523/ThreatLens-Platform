from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    totp_code: Optional[str] = Field(default=None, min_length=6, max_length=8)


class RefreshRequest(BaseModel):
    refresh_token: str


class UserOut(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    role: str
    status: str
    mfa_enabled: bool
    dashboard_layout: Optional[Dict[str, Any]] = None
    last_login_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserOut


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(pattern="^(admin|security_engineer|incident_responder|threat_hunter|soc_analyst|executive)$")


class UserUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    role: Optional[str] = Field(
        default=None,
        pattern="^(admin|security_engineer|incident_responder|threat_hunter|soc_analyst|executive)$",
    )
    status: Optional[str] = Field(default=None, pattern="^(active|disabled|locked)$")


class MfaSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str


class MfaVerifyRequest(BaseModel):
    totp_code: str = Field(min_length=6, max_length=8)


class LayoutUpdateRequest(BaseModel):
    dashboard_layout: Dict[str, Any]
