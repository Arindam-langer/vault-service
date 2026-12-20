from fastapi import APIRouter, Depends, HTTPException, status

from db.audit_crud import create_audit_log
from db.database import get_session
from db.models import APIKey
from db.token_crud import Session
from helper.auth import require_permission
from models.models import AuditOperation, AuditResult, Permission, PII_data
from services.token_service import (
    create_token_service,
    get_token_service,
    revoke_token_service,
    unrevoke_token_service,
)

# add prefix and tags in app router when making key version rotation
router = APIRouter(prefix="/token", tags=["TOKEN"])

# every route needs an api key with the right permission
# the tenant always comes from the key (caller.tenant_id), never from the request


@router.post(
    "/vault",
    status_code=status.HTTP_201_CREATED,
)
def create_token(
    pii_data: PII_data,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_CREATE, AuditOperation.TOKENS_CREATE)),
):
    try:
        response = create_token_service(session=session, pii_data=pii_data, tenant_id=caller.tenant_id)
    except HTTPException as exc:
        result = AuditResult.ERROR if exc.status_code >= 500 else AuditResult.DENIED
        create_audit_log(session, caller, AuditOperation.TOKENS_CREATE, None, result)
        raise
    create_audit_log(session, caller, AuditOperation.TOKENS_CREATE, response["tokenId"], AuditResult.SUCCESS)
    return response


@router.get("/vault/{token_id}")
def get_token(
    token_id: str,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_READ, AuditOperation.TOKENS_READ)),
):
    try:
        response = get_token_service(session=session, token_id=token_id, tenant_id=caller.tenant_id)
    except HTTPException as exc:
        result = AuditResult.ERROR if exc.status_code >= 500 else AuditResult.DENIED
        create_audit_log(session, caller, AuditOperation.TOKENS_READ, token_id, result)
        raise
    create_audit_log(session, caller, AuditOperation.TOKENS_READ, token_id, AuditResult.SUCCESS)
    return response


@router.delete("/vault/{token_id}")
def revoke_token(
    token_id: str,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_REVOKE, AuditOperation.TOKENS_REVOKE)),
):
    try:
        response = revoke_token_service(session=session, token_id=token_id, tenant_id=caller.tenant_id)
    except HTTPException as exc:
        result = AuditResult.ERROR if exc.status_code >= 500 else AuditResult.DENIED
        create_audit_log(session, caller, AuditOperation.TOKENS_REVOKE, token_id, result)
        raise
    create_audit_log(session, caller, AuditOperation.TOKENS_REVOKE, token_id, AuditResult.SUCCESS)
    return response


@router.post("/vault/{token_id}/unrevoke")
def unrevoke_token(
    token_id: str,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_REVOKE, AuditOperation.TOKENS_UNREVOKE)),
):
    try:
        response = unrevoke_token_service(session=session, token_id=token_id, tenant_id=caller.tenant_id)
    except HTTPException as exc:
        result = AuditResult.ERROR if exc.status_code >= 500 else AuditResult.DENIED
        create_audit_log(session, caller, AuditOperation.TOKENS_UNREVOKE, token_id, result)
        raise
    create_audit_log(session, caller, AuditOperation.TOKENS_UNREVOKE, token_id, AuditResult.SUCCESS)
    return response
