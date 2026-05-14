from typing import Callable, Dict

import pytest
from fastapi.testclient import TestClient

from keyvault import auth, models
from keyvault.main import app


@pytest.fixture(autouse=True)
def _reset_state():
    """Reset users, keys, sessions, and caches between tests."""
    models.user_store.reset()
    models.key_store.reset()
    models.seed(models.user_store, models.key_store)
    auth._clear_session_tokens()
    auth._force_cache_refresh()
    yield


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture()
def alice_session(client: TestClient) -> str:
    r = client.post(
        "/auth/login",
        json={"username": "alice", "password": "alice123"},
    )
    assert r.status_code == 200, r.text
    return r.json()["token"]


@pytest.fixture()
def bob_session(client: TestClient) -> str:
    r = client.post(
        "/auth/login",
        json={"username": "bob", "password": "bob123"},
    )
    assert r.status_code == 200, r.text
    return r.json()["token"]


@pytest.fixture()
def admin_session(client: TestClient) -> str:
    r = client.post(
        "/auth/login",
        json={"username": "root", "password": "root123"},
    )
    assert r.status_code == 200, r.text
    return r.json()["token"]


@pytest.fixture()
def session_header() -> Callable[[str], Dict[str, str]]:
    def _h(token: str) -> Dict[str, str]:
        return {"Authorization": f"Bearer {token}"}
    return _h


@pytest.fixture()
def api_key_header() -> Callable[[str], Dict[str, str]]:
    def _h(token: str) -> Dict[str, str]:
        return {"Authorization": f"Bearer {token}"}
    return _h
