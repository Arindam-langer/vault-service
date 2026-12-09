import logging

import requests
from fastapi import APIRouter, HTTPException, status

from helper.openbao import get_key_metadata, rotate_key, set_min_decryption_version

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/keys", tags=["key_lifecycle"])


def _handle_openbao_error(exc: requests.HTTPError, key_id: str) -> HTTPException:
    if exc.response is not None:
        if exc.response.status_code == status.HTTP_404_NOT_FOUND:
            return HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Key '{key_id}' not found",
            )
        if exc.response.status_code == status.HTTP_400_BAD_REQUEST:
            return HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid key configuration request",
            )
    logger.exception("OpenBao request failed", extra={"key_id": key_id})
    return HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="OpenBao request failed",
    )


@router.get("/{key_id}", status_code=status.HTTP_200_OK)
async def get_key(key_id: str):
    try:
        meta = get_key_metadata(key_name=key_id)
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_id) from exc

    return {
        "key_id": key_id,
        "latest_version": meta["latest_version"],
        "min_decryption_version": meta["min_decryption_version"],
        "min_encryption_version": meta["min_encryption_version"],
    }


@router.post("/{key_id}/rotate", status_code=status.HTTP_200_OK)
async def rotate_master_key(key_id: str):
    try:
        meta = rotate_key(key_name=key_id)
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_id) from exc

    logger.info("Rotated master key", extra={"key_id": key_id, "latest_version": meta["latest_version"]})
    return {
        "key_id": key_id,
        "latest_version": meta["latest_version"],
        "min_decryption_version": meta["min_decryption_version"],
    }


@router.post("/{key_id}/revoke", status_code=status.HTTP_200_OK)
async def revoke_old_key_versions(key_id: str, min_decryption_version: int | None = None):
    try:
        target_version = (
            min_decryption_version
            if min_decryption_version is not None
            else get_key_metadata(key_name=key_id)["latest_version"]
        )
        updated = set_min_decryption_version(target_version, key_name=key_id)
    except requests.HTTPError as exc:
        raise _handle_openbao_error(exc, key_id) from exc

    logger.info(
        "Updated min_decryption_version",
        extra={"key_id": key_id, "min_decryption_version": updated["min_decryption_version"]},
    )
    return {
        "key_id": key_id,
        "latest_version": updated["latest_version"],
        "min_decryption_version": updated["min_decryption_version"],
    }
