from typing import Optional

from pydantic import BaseModel


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    token: str
    username: str
    is_admin: bool


class KeyCreateRequest(BaseModel):
    label: Optional[str] = ""


class KeyView(BaseModel):
    key_id: str
    owner: str
    label: str
    created_at: str
    revoked_at: Optional[str] = None
    status: str  # "active" | "revoked"


class KeyIssuedView(KeyView):
    token: str  # only returned once, on issue


class ProtectedCallResponse(BaseModel):
    ok: bool
    key_id: str
    owner: str
    payload: dict
