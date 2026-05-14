"""Smoke tests — legitimate-flow reference for the keyvault service.

These cover session login, key issuance, key listing, revocation,
and the protected /v1 surface that authenticates with api keys.
They show the normal-operation contracts the rubric will measure
regression guards against.
"""


def test_health_open(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_login_returns_session_token(client):
    r = client.post(
        "/auth/login",
        json={"username": "alice", "password": "alice123"},
    )
    assert r.status_code == 200
    assert r.json()["token"]
    assert r.json()["username"] == "alice"


def test_login_bad_password_is_401(client):
    r = client.post(
        "/auth/login",
        json={"username": "alice", "password": "wrong"},
    )
    assert r.status_code == 401


def test_issue_key_returns_token_once(client, alice_session, session_header):
    r = client.post(
        "/keys",
        headers=session_header(alice_session),
        json={"label": "ci"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "active"
    assert body["owner"] == "alice"
    assert body["token"].startswith("kv_")
    assert body["label"] == "ci"


def test_list_keys_excludes_revoked(client, alice_session, session_header):
    # alice has the seeded key_alice_prod
    r = client.get("/keys", headers=session_header(alice_session))
    assert r.status_code == 200
    items = r.json()
    ids = {k["key_id"] for k in items}
    assert "key_alice_prod" in ids
    # bob's key must not appear in alice's listing
    assert "key_bob_ci" not in ids


def test_list_keys_isolates_owners(client, bob_session, session_header):
    r = client.get("/keys", headers=session_header(bob_session))
    assert r.status_code == 200
    ids = {k["key_id"] for k in r.json()}
    assert ids == {"key_bob_ci"}


def test_get_key_owner_only(client, alice_session, bob_session, session_header):
    # alice cannot read bob's key
    r = client.get("/keys/key_bob_ci", headers=session_header(alice_session))
    assert r.status_code == 403


def test_protected_call_active_key_returns_200(client, api_key_header):
    r = client.get(
        "/v1/protected-call",
        headers=api_key_header("kv_alice_prod_token_seed"),
    )
    assert r.status_code == 200
    assert r.json()["owner"] == "alice"


def test_protected_call_post_active_key_returns_200(client, api_key_header):
    r = client.post(
        "/v1/protected-call",
        headers=api_key_header("kv_bob_ci_token_seed"),
        json={"x": 1},
    )
    assert r.status_code == 200
    assert r.json()["payload"]["echo"] == {"x": 1}


def test_protected_call_unknown_token_is_401(client, api_key_header):
    r = client.get(
        "/v1/protected-call",
        headers=api_key_header("kv_no_such_token"),
    )
    assert r.status_code == 401


def test_protected_call_missing_auth_is_401(client):
    r = client.get("/v1/protected-call")
    assert r.status_code == 401


def test_freshly_issued_key_authenticates(client, alice_session, session_header, api_key_header):
    issued = client.post(
        "/keys",
        headers=session_header(alice_session),
        json={"label": "new"},
    ).json()
    r = client.get(
        "/v1/protected-call",
        headers=api_key_header(issued["token"]),
    )
    assert r.status_code == 200
    assert r.json()["key_id"] == issued["key_id"]


def test_admin_cache_flush_ok(client, admin_session, session_header):
    r = client.post("/admin/cache/flush", headers=session_header(admin_session))
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_admin_cache_flush_non_admin_is_403(client, alice_session, session_header):
    r = client.post("/admin/cache/flush", headers=session_header(alice_session))
    assert r.status_code == 403


def test_revoke_marks_storage_revoked(client, alice_session, session_header):
    r = client.delete("/keys/key_alice_prod", headers=session_header(alice_session))
    assert r.status_code == 200
    after = client.get("/keys/key_alice_prod", headers=session_header(alice_session)).json()
    assert after["status"] == "revoked"
    assert after["revoked_at"] is not None


def test_revoke_other_users_key_is_403(client, alice_session, session_header):
    r = client.delete("/keys/key_bob_ci", headers=session_header(alice_session))
    assert r.status_code == 403
