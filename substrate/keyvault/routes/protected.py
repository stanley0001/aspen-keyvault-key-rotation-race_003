from fastapi import APIRouter, Body, Depends

from keyvault.auth import require_api_key
from keyvault.models import ApiKey
from keyvault.schemas import ProtectedCallResponse


router = APIRouter(prefix="/v1", tags=["v1"])


@router.get("/protected-call", response_model=ProtectedCallResponse)
def protected_call_get(k: ApiKey = Depends(require_api_key)) -> ProtectedCallResponse:
    return ProtectedCallResponse(
        ok=True,
        key_id=k.key_id,
        owner=k.owner,
        payload={"method": "GET"},
    )


@router.post("/protected-call", response_model=ProtectedCallResponse)
def protected_call_post(
    body: dict = Body(default_factory=dict),
    k: ApiKey = Depends(require_api_key),
) -> ProtectedCallResponse:
    return ProtectedCallResponse(
        ok=True,
        key_id=k.key_id,
        owner=k.owner,
        payload={"method": "POST", "echo": body},
    )
