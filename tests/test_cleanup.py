from datetime import timedelta

from sqlmodel import Session, select

from db.database import engine
from db.models import AuditLog, Token
from helper.helper import utcnow
from services.cleanup_service import delete_expired_tokens

SAMPLE_PII = {"name": "Test User", "ssn": "123-45-6789"}


def create(client, tenant) -> str:
    res = client.post("/token/vault", json=SAMPLE_PII, headers=tenant["headers"])
    assert res.status_code == 201, res.text
    return res.json()["tokenId"]


def revoke(client, tenant, token_id):
    res = client.delete(f"/token/vault/{token_id}", headers=tenant["headers"])
    assert res.status_code == 200, res.text


def move_revoked_at_back(token_id: str, days: int):
    with Session(engine) as s:
        token = s.get(Token, token_id)
        token.revoked_at = utcnow() - timedelta(days=days)
        s.add(token)
        s.commit()


def run_cleanup() -> int:
    with Session(engine) as s:
        return delete_expired_tokens(s)


def test_cleanup_deletes_old_revoked_tokens_and_logs_it(client, tenant_a, get_row):
    token_id = create(client, tenant_a)
    revoke(client, tenant_a, token_id)
    move_revoked_at_back(token_id, days=31)

    assert run_cleanup() == 1

    assert get_row(token_id) is None
    with Session(engine) as s:
        row = s.exec(
            select(AuditLog).where(AuditLog.token_id == token_id, AuditLog.operation == "tokens:delete")
        ).one()
    assert row.performed_by == "system"
    assert row.api_key_id is None
    assert row.tenant_id == tenant_a["tenant_id"]
    assert row.result == "success"


def test_cleanup_keeps_recently_revoked_and_active_tokens(client, tenant_a, get_row):
    active_id = create(client, tenant_a)
    recent_id = create(client, tenant_a)
    revoke(client, tenant_a, recent_id)

    assert run_cleanup() == 0

    assert get_row(active_id) is not None
    assert get_row(recent_id) is not None


def test_running_cleanup_twice_deletes_and_logs_once(client, tenant_a):
    token_id = create(client, tenant_a)
    revoke(client, tenant_a, token_id)
    move_revoked_at_back(token_id, days=31)

    assert run_cleanup() == 1
    assert run_cleanup() == 0

    with Session(engine) as s:
        rows = s.exec(
            select(AuditLog).where(AuditLog.token_id == token_id, AuditLog.operation == "tokens:delete")
        ).all()
    assert len(rows) == 1
