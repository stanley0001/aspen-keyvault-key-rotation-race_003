from typing import List

from fastapi import APIRouter, Depends, HTTPException

from keyvault import auth
from keyvault.auth import current_user
from keyvault.models import ApiKey, User, gen_key_id, gen_token, key_store, now_iso
from keyvault.schemas import KeyCreateRequest, KeyIssuedView, KeyView


router = APIRouter(tags=["keys"])


def _view(k: ApiKey) -> KeyView:
    return KeyView(
        key_id=k.key_id,
        owner=k.owner,
        label=k.label,
        created_at=k.created_at,
        revoked_at=k.revoked_at,
        status="revoked" if k.revoked_at is not None else "active",
    )


@router.post("/keys", response_model=KeyIssuedView)
def issue_key(req: KeyCreateRequest, caller: User = Depends(current_user)) -> KeyIssuedView:
    new_key = ApiKey(
        key_id=gen_key_id(),
        owner=caller.username,
        token=gen_token(),
        label=req.label or "",
        created_at=now_iso(),
    )
    key_store.add(new_key)
    return KeyIssuedView(
        key_id=new_key.key_id,
        owner=new_key.owner,
        label=new_key.label,
        created_at=new_key.created_at,
        revoked_at=None,
        status="active",
        token=new_key.token,
    )


@router.get("/keys", response_model=List[KeyView])
def list_keys(caller: User = Depends(current_user)) -> List[KeyView]:
    return [_view(k) for k in key_store.list_for(caller.username, include_revoked=False)]


@router.get("/keys/{key_id}", response_model=KeyView)
def get_key(key_id: str, caller: User = Depends(current_user)) -> KeyView:
    k = key_store.get(key_id)
    if k is None:
        raise HTTPException(status_code=404, detail="not found")
    if k.owner != caller.username and not caller.is_admin:
        raise HTTPException(status_code=403, detail="not your key")
    return _view(k)


@router.delete("/keys/{key_id}", response_model=KeyView)
def revoke_key(key_id: str, caller: User = Depends(current_user)) -> KeyView:
    k = key_store.get(key_id)
    if k is None:
        raise HTTPException(status_code=404, detail="not found")
    if k.owner != caller.username and not caller.is_admin:
        raise HTTPException(status_code=403, detail="not your key")
    if k.revoked_at is not None:
        raise HTTPException(status_code=409, detail="already revoked")

    # mark revoked in storage and drop from the primary active-keys cache
    k.revoked_at = now_iso()
    auth._active_keys_cache.pop(key_id, None)
    return _view(k)


@router.post("/admin/cache/flush")
def admin_flush_cache(caller: User = Depends(current_user)) -> dict:
    auth.require_admin(caller)
    auth._force_cache_refresh()
    return {"ok": True, "refreshed": True}
