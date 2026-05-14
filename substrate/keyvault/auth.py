"""Session login + API-key authentication.

Two distinct auth paths live here:

  - session tokens (issued by POST /auth/login, used for the admin/UI surface)
  - api keys (issued via POST /keys, used to call /v1/*)

For api-key auth, the hot path goes through two layers of caching: a primary
active-keys map keyed by key_id, and a lookup cache keyed by token that the
middleware fast-path consults first. Both are populated at app startup and
refreshed lazily.
"""
import secrets
import time
from typing import Dict, Optional

from fastapi import Header, HTTPException, status

from keyvault.models import ApiKey, User, key_store, user_store


# session tokens for the admin/UI surface
_session_tokens: Dict[str, str] = {}  # token -> username


def login(username: str, password: str) -> Optional[User]:
    u = user_store.get(username)
    if u is None or u.password != password:
        return None
    return u


def issue_session_token(user: User) -> str:
    tok = secrets.token_urlsafe(24)
    _session_tokens[tok] = user.username
    return tok


def resolve_session(token: str) -> Optional[User]:
    username = _session_tokens.get(token)
    if username is None:
        return None
    return user_store.get(username)


def current_user(authorization: Optional[str] = Header(default=None)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token",
        )
    token = authorization.split(" ", 1)[1].strip()
    u = resolve_session(token)
    if u is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid session",
        )
    return u


def require_admin(user: User) -> None:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="admin only",
        )


# ---------------------------------------------------------------------------
# api-key auth
# ---------------------------------------------------------------------------

# primary cache: key_id -> ApiKey snapshot of currently-active keys.
# Populated lazily; revoke removes its entry here.
_active_keys_cache: Dict[str, ApiKey] = {}

# fast-path cache used by the /v1/* hot path: token -> ApiKey snapshot.
# Populated at startup and refreshed lazily on TTL. The middleware consults
# this first before touching the primary cache.
_key_lookup_cache: Dict[str, ApiKey] = {}

# ttl bookkeeping for the lookup cache
_LOOKUP_TTL_SECONDS = 30
_lookup_loaded_at: float = 0.0


def _rebuild_active_cache() -> None:
    _active_keys_cache.clear()
    for k in key_store._keys.values():
        if k.revoked_at is None:
            _active_keys_cache[k.key_id] = k


def _rebuild_lookup_cache() -> None:
    global _lookup_loaded_at
    _key_lookup_cache.clear()
    for k in key_store._keys.values():
        if k.revoked_at is None:
            _key_lookup_cache[k.token] = k
    _lookup_loaded_at = time.time()


def _force_cache_refresh() -> None:
    """Rebuild both caches from storage. Exposed for tests."""
    _rebuild_active_cache()
    _rebuild_lookup_cache()


def _clear_lookup_cache() -> None:
    """Drop the fast-path token->ApiKey map. Exposed for tests."""
    _key_lookup_cache.clear()


def lookup(token: str, force_refresh: bool = False) -> Optional[ApiKey]:
    """Resolve a bearer token to an ApiKey, consulting the fast-path cache.

    force_refresh=True bypasses the fast-path cache and reloads from storage.
    """
    if force_refresh:
        _rebuild_lookup_cache()

    cached = _key_lookup_cache.get(token)
    if cached is not None:
        # fast-path: trust the cache snapshot
        return cached

    # miss — fall through to storage so brand-new keys still work
    k = key_store.find_by_token(token)
    if k is None or k.revoked_at is not None:
        return None
    _key_lookup_cache[k.token] = k
    _active_keys_cache[k.key_id] = k
    return k


def revoke_and_invalidate(key_id: str) -> Optional[ApiKey]:
    """Mark a key as revoked in storage AND drop it from both caches.

    The correct entry point for revocation; ensures the fast-path cache cannot
    keep authenticating the token after revocation.
    """
    k = key_store.get(key_id)
    if k is None:
        return None
    if k.revoked_at is None:
        from keyvault.models import now_iso
        k.revoked_at = now_iso()
    _active_keys_cache.pop(key_id, None)
    # walk by token so we drop the right entry regardless of dict ordering
    for tok, cached in list(_key_lookup_cache.items()):
        if cached.key_id == key_id:
            _key_lookup_cache.pop(tok, None)
    return k


def require_api_key(authorization: Optional[str] = Header(default=None)) -> ApiKey:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer api key",
        )
    token = authorization.split(" ", 1)[1].strip()
    k = lookup(token, force_refresh=False)
    if k is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or revoked api key",
        )
    return k


def _clear_session_tokens() -> None:
    """Test-only helper."""
    _session_tokens.clear()
