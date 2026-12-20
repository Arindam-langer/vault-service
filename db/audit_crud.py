from sqlmodel import Session, select

from helper.helper import create_uuid
from models.models import AuditOperation, AuditResult, PerformedBy

from .models import APIKey, AuditLog


def create_audit_log(
    session: Session,
    caller: APIKey,
    operation: AuditOperation,
    token_id: str | None,
    result: AuditResult,
) -> AuditLog:
    row = AuditLog(
        event_id=create_uuid("event"),
        tenant_id=caller.tenant_id,
        performed_by=PerformedBy.API_KEY.value,
        api_key_id=caller.api_key_id,
        operation=operation.value,
        token_id=token_id,
        result=result.value,
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


def list_audit_logs(
    session: Session,
    tenant_id: str,
    token_id: str | None,
    limit: int,
    offset: int,
) -> list[AuditLog]:
    statement = select(AuditLog).where(AuditLog.tenant_id == tenant_id)
    if token_id is not None:
        statement = statement.where(AuditLog.token_id == token_id)
    statement = statement.order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
    return list(session.exec(statement).all())
