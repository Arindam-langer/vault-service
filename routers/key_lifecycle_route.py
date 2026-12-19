import logging

import requests
from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session

from db.database import get_session
from db.models import APIKey
from db.tenant_crud import get_tenant
from helper.auth import require_permission
from helper.openbao import get_key_metadata, rotate_key, set_min_decryption_version
from models.models import Permission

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
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE)),
):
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


@router.post("/rotate", status_code=status.HTTP_200_OK)
def rotate_master_key(
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE)),
):
    key_name = get_tenant(session, caller.tenant_id).kms_key_name
    try:
        meta = rotate_key(key_name)
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_name) from exc

    logger.info(
        "Rotated master key",
        extra={"tenant_id": caller.tenant_id, "latest_version": meta["latest_version"]},
    )
    return {
        "latest_version": meta["latest_version"],
        "min_decryption_version": meta["min_decryption_version"],
    }


@router.post("/retire", status_code=status.HTTP_200_OK)
def retire_old_key_versions(
    min_decryption_version: int | None = None,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.ENCRYPTION_ROTATE)),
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
        updated = set_min_decryption_version(target_version, key_name=key_name)
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_name) from exc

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
