import pytest
import requests
from conftest import ALL_TOKEN_PERMS, _delete_openbao_key, _make_tenant

from helper.openbao import decrypt_dek, rotate_key
from services.rewrap_service import rewrap_all_tenants, rewrap_tenant_tokens

SAMPLE_PII = {"name": "Test User", "ssn": "123-45-6789"}


# fresh tenant per test, because retire changes the tenant's key for good
@pytest.fixture
def tenant(client):
    t = _make_tenant(client, "rewrap tenant", ALL_TOKEN_PERMS)
    yield t
    _delete_openbao_key(t["kms_key_name"])


def create(client, tenant) -> str:
    res = client.post("/token/vault", json=SAMPLE_PII, headers=tenant["headers"])
    assert res.status_code == 201, res.text
    return res.json()["tokenId"]


def progress(client, tenant) -> dict:
    res = client.get("/v1/encryption-keys/rewrap", headers=tenant["headers"])
    assert res.status_code == 200, res.text
    return res.json()


def test_rotate_rewraps_every_token_and_they_still_read(client, tenant, get_row):
    ids = [create(client, tenant) for _ in range(3)]

    res = client.post("/v1/encryption-keys/rotate", headers=tenant["headers"])
    assert res.status_code == 200, res.text
    latest = res.json()["latest_version"]

    # TestClient runs the background task before the response comes back
    for token_id in ids:
        assert get_row(token_id).key_version == str(latest)
        read = client.get(f"/token/vault/{token_id}", headers=tenant["headers"])
        assert read.json()["pii_data"] == SAMPLE_PII
    assert progress(client, tenant)["tokens_on_old_versions"] == 0


def test_retire_waits_for_rewrap_then_old_version_cant_decrypt(client, tenant, get_row):
    ids = [create(client, tenant) for _ in range(2)]
    old_dek = get_row(ids[0]).encrypted_dek
    # rotate in openbao directly, so the worker doesn't run (like a crash right after rotate)
    rotate_key(tenant["kms_key_name"])

    assert progress(client, tenant)["tokens_on_old_versions"] == 2
    res = client.post("/v1/encryption-keys/retire", headers=tenant["headers"])
    assert res.status_code == 409
    assert "2 tokens" in res.json()["detail"]

    assert rewrap_tenant_tokens(tenant["tenant_id"], tenant["kms_key_name"]) == 2
    assert progress(client, tenant)["tokens_on_old_versions"] == 0

    res = client.post("/v1/encryption-keys/retire", headers=tenant["headers"])
    assert res.status_code == 200, res.text
    with pytest.raises(requests.HTTPError):
        decrypt_dek(old_dek, tenant["kms_key_name"])
    # rewrapped tokens still read after retire
    read = client.get(f"/token/vault/{ids[0]}", headers=tenant["headers"])
    assert read.json()["pii_data"] == SAMPLE_PII


def test_restart_check_finishes_what_a_crash_left_behind(client, tenant, get_row):
    token_id = create(client, tenant)
    rotate_key(tenant["kms_key_name"])  # rotated, but the worker "crashed" before running
    assert progress(client, tenant)["tokens_on_old_versions"] == 1

    # what the lifespan loop runs at startup
    rewrap_all_tenants()

    assert progress(client, tenant)["tokens_on_old_versions"] == 0
    assert get_row(token_id).key_version == str(progress(client, tenant)["latest_version"])


def test_client_can_start_rewrap_and_poll_until_done(client, tenant):
    create(client, tenant)
    rotate_key(tenant["kms_key_name"])  # rotated, worker didn't run
    before = progress(client, tenant)
    assert before["tokens_on_old_versions"] == 1
    assert before["done"] is False

    res = client.post("/v1/encryption-keys/rewrap", headers=tenant["headers"])
    assert res.status_code == 202, res.text

    assert progress(client, tenant)["tokens_on_old_versions"] == 0
    assert progress(client, tenant)["done"] is True
