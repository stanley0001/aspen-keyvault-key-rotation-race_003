from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional
import secrets


@dataclass
class User:
    username: str
    password: str
    display_name: str = ""
    is_admin: bool = False


@dataclass
class ApiKey:
    key_id: str
    owner: str          # username of issuing user
    token: str          # the secret presented as Bearer to /v1/*
    label: str = ""
    created_at: str = ""
    revoked_at: Optional[str] = None


class UserStore:
    def __init__(self) -> None:
        self._users: Dict[str, User] = {}

    def add(self, user: User) -> None:
        self._users[user.username] = user

    def get(self, username: str) -> Optional[User]:
        return self._users.get(username)

    def reset(self) -> None:
        self._users.clear()


class KeyStore:
    def __init__(self) -> None:
        self._keys: Dict[str, ApiKey] = {}  # key_id -> ApiKey

    def add(self, key: ApiKey) -> None:
        self._keys[key.key_id] = key

    def get(self, key_id: str) -> Optional[ApiKey]:
        return self._keys.get(key_id)

    def list_for(self, username: str, include_revoked: bool = False) -> List[ApiKey]:
        out = []
        for k in self._keys.values():
            if k.owner != username:
                continue
            if not include_revoked and k.revoked_at is not None:
                continue
            out.append(k)
        return out

    def find_by_token(self, token: str) -> Optional[ApiKey]:
        for k in self._keys.values():
            if k.token == token:
                return k
        return None

    def reset(self) -> None:
        self._keys.clear()


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def gen_key_id() -> str:
    return "key_" + secrets.token_hex(6)


def gen_token() -> str:
    return "kv_" + secrets.token_urlsafe(20)


def seed(users: UserStore, keys: KeyStore) -> None:
    users.add(User(
        username="root",
        password="root123",
        display_name="Root Admin",
        is_admin=True,
    ))
    users.add(User(
        username="alice",
        password="alice123",
        display_name="Alice",
    ))
    users.add(User(
        username="bob",
        password="bob123",
        display_name="Bob",
    ))

    # alice has one active key
    keys.add(ApiKey(
        key_id="key_alice_prod",
        owner="alice",
        token="kv_alice_prod_token_seed",
        label="prod-integration",
        created_at="2025-10-01T09:00:00+00:00",
    ))
    # bob has one active key
    keys.add(ApiKey(
        key_id="key_bob_ci",
        owner="bob",
        token="kv_bob_ci_token_seed",
        label="ci-runner",
        created_at="2025-10-04T15:22:00+00:00",
    ))


user_store = UserStore()
key_store = KeyStore()
seed(user_store, key_store)
