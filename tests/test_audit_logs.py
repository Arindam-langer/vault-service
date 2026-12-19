import pytest
from conftest import ALL_TOKEN_PERMS, _delete_openbao_key, _make_tenant
from sqlmodel import Session, select

from db.database import engine
from db.models import AuditLog

SAMPLE_PII = {"name": "Test User", "ssn": "123-45-6789"}


@pytest.fixture
def tenant(client):
    t = _make_tenant(client, "audit tenant", ALL_TOKEN_PERMS + ["logs:read"])
    yield t
    _delete_openbao_key(t["kms_key_name"])


@pytest.fixture
def other_tenant(client):
    t = _make_tenant(client, "other audit tenant", ALL_TOKEN_PERMS + ["logs:read"])
    yield t
    _delete_openbao_key(t["kms_key_name"])


def get_logs(client, tenant, **params) -> list[dict]:
    res = client.get("/v1/audit-logs", params=params, headers=tenant["headers"])
    assert res.status_code == 200, res.text
    return res.json()


def test_create_read_revoke_are_logged(client, tenant):
    res = client.post("/token/vault", json=SAMPLE_PII, headers=tenant["headers"])
    token_id = res.json()["tokenId"]
    client.get(f"/token/vault/{token_id}", headers=tenant["headers"])
    client.delete(f"/token/vault/{token_id}", headers=tenant["headers"])

    rows = get_logs(client, tenant, token_id=token_id)

    assert [(r["operation"], r["result"]) for r in rows] == [
        ("tokens:revoke", "success"),
        ("tokens:read", "success"),
        ("tokens:create", "success"),
    ]


def test_denied_read_is_logged(client, tenant):
    res = client.get("/token/vault/token_does_not_exist", headers=tenant["headers"])
    assert res.status_code == 404

    rows = get_logs(client, tenant, token_id="token_does_not_exist")

    assert [(r["operation"], r["result"]) for r in rows] == [("tokens:read", "denied")]


def test_tenant_only_sees_its_own_logs(client, tenant, other_tenant):
    res = client.post("/token/vault", json=SAMPLE_PII, headers=other_tenant["headers"])
    other_token_id = res.json()["tokenId"]

    rows = get_logs(client, tenant)

    assert all(r["tenant_id"] == tenant["tenant_id"] for r in rows)
    assert get_logs(client, tenant, token_id=other_token_id) == []


def test_reading_logs_is_logged_and_paginated(client, tenant):
    get_logs(client, tenant)
    get_logs(client, tenant)

    rows = get_logs(client, tenant, limit=2)

    assert len(rows) == 2
    assert all(r["operation"] == "logs:read" for r in rows)


def test_key_without_logs_read_gets_403_and_is_logged(client):
    reader = _make_tenant(client, "no logs tenant", ["tokens:read"])

    res = client.get("/v1/audit-logs", headers=reader["headers"])

    assert res.status_code == 403
    with Session(engine) as s:
        rows = s.exec(select(AuditLog).where(AuditLog.tenant_id == reader["tenant_id"])).all()
    assert [(r.operation, r.result) for r in rows] == [("logs:read", "denied")]
    _delete_openbao_key(reader["kms_key_name"])
