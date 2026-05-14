from fastapi import APIRouter, HTTPException, status

from keyvault import auth
from keyvault.schemas import LoginRequest, LoginResponse


router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=LoginResponse)
def login_endpoint(req: LoginRequest) -> LoginResponse:
    u = auth.login(req.username, req.password)
    if u is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid credentials",
        )
    token = auth.issue_session_token(u)
    return LoginResponse(token=token, username=u.username, is_admin=u.is_admin)
