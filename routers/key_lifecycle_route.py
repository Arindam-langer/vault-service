import logging

import requests
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlmodel import Session

from db.audit_crud import create_audit_log
from db.database import get_session
from db.models import APIKey
from db.tenant_crud import get_tenant
from db.token_crud import count_tokens_below_version
from helper.auth import require_permission
from helper.openbao import get_key_metadata, rotate_key, set_min_decryption_version
from models.models import AuditOperation, AuditResult, Permission
from services.rewrap_service import rewrap_tenant_tokens

logger = logging.getLogger(__name__)

# the caller's own tenant master key in openbao. no key name in the url,
# the key always comes from the api key's tenant so nobody can touch another tenant's key
router = APIRouter(prefix="/v1/encryption-keys", tags=["key_lifecycle"])

# plain def: openbao calls block


def _handle_openbao_error(exc: requests.HTTPError, key_name: str) -> HTTPException:
    if exc.response is not None:
        if exc.response.status_code == status.HTTP_404_NOT_FOUND:
            return HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Key not found",
            )
        if exc.response.status_code == status.HTTP_400_BAD_REQUEST:
            return HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid key configuration request",
            )
    logger.exception("OpenBao request failed", extra={"key_name": key_name})
    return HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="OpenBao request failed",
    )


@router.get("", status_code=status.HTTP_200_OK)
def get_key(
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE, AuditOperation.ENCRYPTION_ROTATE)),
):
    # not audited: only version numbers, nothing secret and nothing changes
    key_name = get_tenant(session, caller.tenant_id).kms_key_name
    try:
        meta = get_key_metadata(key_name)
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_name) from exc

    return {
        "latest_version": meta["latest_version"],
        "min_decryption_version": meta["min_decryption_version"],
        "min_encryption_version": meta["min_encryption_version"],
    }


@router.post("/rewrap", status_code=status.HTTP_202_ACCEPTED)
def start_rewrap(
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE, AuditOperation.ENCRYPTION_ROTATE)),
):
    # same worker rotate starts. safe to call any number of times.
    # not audited: maintenance, it doesn't change who can access what
    key_name = get_tenant(session, caller.tenant_id).kms_key_name
    background_tasks.add_task(rewrap_tenant_tokens, caller.tenant_id, key_name)
    return {"message": "rewrap started. poll GET /v1/encryption-keys/rewrap for progress"}


@router.get("/rewrap", status_code=status.HTTP_200_OK)
def get_rewrap_progress(
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE, AuditOperation.ENCRYPTION_ROTATE)),
):
    # not audited: a progress check that gets polled, logging it would flood the audit log
    key_name = get_tenant(session, caller.tenant_id).kms_key_name
    try:
        latest = get_key_metadata(key_name)["latest_version"]
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_name) from exc

    left = count_tokens_below_version(session, caller.tenant_id, latest)
    # done = every token is on the latest version, safe to retire
    return {"latest_version": latest, "tokens_on_old_versions": left, "done": left == 0}


@router.post("/rotate", status_code=status.HTTP_200_OK)
def rotate_master_key(
    background_tasks: BackgroundTasks,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE, AuditOperation.ENCRYPTION_ROTATE)),
):
    key_name = get_tenant(session, caller.tenant_id).kms_key_name
    try:
        meta = rotate_key(key_name)
    except requests.HTTPError as exc:
        http_exc = _handle_openbao_error(exc, key_name)
        result = AuditResult.ERROR if http_exc.status_code >= 500 else AuditResult.DENIED
        create_audit_log(session, caller, AuditOperation.ENCRYPTION_ROTATE, None, result)
        raise http_exc from exc

    create_audit_log(session, caller, AuditOperation.ENCRYPTION_ROTATE, None, AuditResult.SUCCESS)
    logger.info(
        "Rotated master key",
        extra={"tenant_id": caller.tenant_id, "latest_version": meta["latest_version"]},
    )
    # runs after the response is sent
    background_tasks.add_task(rewrap_tenant_tokens, caller.tenant_id, key_name)
    return {
        "latest_version": meta["latest_version"],
        "min_decryption_version": meta["min_decryption_version"],
        "message": f"key rotated. updating your tokens to v{meta['latest_version']} in the background. poll GET /v1/encryption-keys/rewrap for progress",
    }


@router.post("/retire", status_code=status.HTTP_200_OK)
def retire_old_key_versions(
    min_decryption_version: int | None = None,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE, AuditOperation.ENCRYPTION_RETIRE)),
):
    # old versions below min_decryption_version can't decrypt anymore (reversible, nothing is deleted)
    # no version given = retire everything except the latest
    key_name = get_tenant(session, caller.tenant_id).kms_key_name
    try:
        target_version = (
            min_decryption_version
            if min_decryption_version is not None
            else get_key_metadata(key_name)["latest_version"]
        )
        # retiring now would lock these tokens out, so wait for the rewrap to finish
        left = count_tokens_below_version(session, caller.tenant_id, target_version)
        if left > 0:
            create_audit_log(session, caller, AuditOperation.ENCRYPTION_RETIRE, None, AuditResult.DENIED)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{left} tokens still on old key versions, wait for the rewrap to finish",
            )
        updated = set_min_decryption_version(target_version, key_name=key_name)
    except requests.HTTPError as exc:
        http_exc = _handle_openbao_error(exc, key_name)
        result = AuditResult.ERROR if http_exc.status_code >= 500 else AuditResult.DENIED
        create_audit_log(session, caller, AuditOperation.ENCRYPTION_RETIRE, None, result)
        raise http_exc from exc

    create_audit_log(session, caller, AuditOperation.ENCRYPTION_RETIRE, None, AuditResult.SUCCESS)
    logger.info(
        "Updated min_decryption_version",
        extra={
            "tenant_id": caller.tenant_id,
            "min_decryption_version": updated["min_decryption_version"],
        },
    )
    return {
        "latest_version": updated["latest_version"],
        "min_decryption_version": updated["min_decryption_version"],
    }
