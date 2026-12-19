from fastapi import APIRouter, Depends, Query
from sqlmodel import Session

from db.audit_crud import create_audit_log, list_audit_logs
from db.database import get_session
from db.models import APIKey, AuditLog
from helper.auth import require_permission
from models.models import AuditOperation, AuditResult, Permission

router = APIRouter(prefix="/v1/audit-logs", tags=["AUDIT_LOGS"])


@router.get("", response_model=list[AuditLog])
def get_audit_logs(
    token_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.LOGS_READ, AuditOperation.LOGS_READ)),
):
    create_audit_log(session, caller, AuditOperation.LOGS_READ, None, AuditResult.SUCCESS)
    return list_audit_logs(session, caller.tenant_id, token_id, limit, offset)
