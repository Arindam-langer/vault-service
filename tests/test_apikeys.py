import hashlib

import pytest
from conftest import ADMIN, _delete_openbao_key, _make_tenant
from sqlmodel import Session

from db.database import engine
from db.models import APIKey


@pytest.fixture(scope="module")
def tenant(client):
    t = _make_tenant(client, "apikey tenant", ["tokens:read"])
    yield t
    _delete_openbao_key(t["kms_key_name"])


def new_key(client, tenant) -> dict:
    res = client.post(
        f"/v1/tenants/{tenant['tenant_id']}/api-keys",
        json={"key_name": "test key", "permissions": ["tokens:read"]},
        headers=ADMIN,
    )
    assert res.status_code == 201, res.text
    return res.json()


def call(client, raw_key: str) -> int:
    # an unknown token id: a good key gets 404, a bad key gets 401 before that
    res = client.get("/token/vault/token_does-not-exist", headers={"Authorization": f"Bearer {raw_key}"})
    return res.status_code


def test_good_key_gets_past_auth(client, tenant):
    assert call(client, new_key(client, tenant)["api_key"]) == 404


def test_real_prefix_wrong_secret_gets_401(client, tenant):
    raw = new_key(client, tenant)["api_key"]
    prefix = raw[:11]  # "vk_" + 8 hex, the part that finds the row
    assert call(client, f"{prefix}_not-the-real-secret") == 401


def test_made_up_key_gets_401(client):
    assert call(client, "vk_00000000_made-up") == 401


def test_revoked_api_key_gets_401(client, tenant):
    key = new_key(client, tenant)
    res = client.delete(f"/v1/api-keys/{key['api_key_id']}", headers=ADMIN)
    assert res.status_code == 200, res.text
    assert call(client, key["api_key"]) == 401


def test_rotated_api_key_old_one_stops_working(client, tenant):
    key = new_key(client, tenant)
    res = client.post(f"/v1/api-keys/{key['api_key_id']}/rotate", headers=ADMIN)
    assert res.status_code == 200, res.text
    assert call(client, key["api_key"]) == 401
    assert call(client, res.json()["api_key"]) == 404


def test_stored_hash_is_sha256_not_the_raw_key(client, tenant):
    key = new_key(client, tenant)
    with Session(engine) as s:
        row = s.get(APIKey, key["api_key_id"])
    assert row.key_hash == hashlib.sha256(key["api_key"].encode()).hexdigest()
    assert key["api_key"] not in (row.key_hash, row.key_prefix)
