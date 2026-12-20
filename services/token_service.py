import logging

from fastapi import HTTPException, status

from db.tenant_crud import get_tenant
from db.token_crud import create_token, get_token, save_token, update_wrapped_dek
from helper.crypto import decrypt_data, encrypt_data
from helper.helper import utcnow
from helper.openbao import get_key_metadata, rewrap_dek

logger = logging.getLogger(__name__)


def create_token_service(session, pii_data, tenant_id):
    # tenant_id comes from the api key, never from the request
    tenant = get_tenant(session, tenant_id)
    try:
        token = encrypt_data(pii_data, tenant_id, tenant.kms_key_name)
        logger.info(
            "Encrypted PII payload and generated token",
            extra={"token_id": token.token_id},
        )
    except Exception as exc:
        logger.exception("Encryption failed for PII payload")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to encrypt PII data",
        ) from exc

    try:
        create_token(session, token)
        logger.info("Persisted token to database", extra={"token_id": token.token_id})
    except Exception as exc:
        session.rollback()
        logger.exception(
            "Database persist failed for token", extra={"token_id": token.token_id}
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist token in database",
        ) from exc

    return {"tokenId": token.token_id}


def get_token_service(session, token_id, tenant_id):
    db_data = get_token(session, token_id, tenant_id)

    if db_data is None:
        logger.warning("Token not found", extra={"token_id": token_id})
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Token not found",
        )
    if db_data.revoked is True:
        logger.warning("Attempt to access revoked token", extra={"token_id": token_id})
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Token is already revoked",
        )

    tenant = get_tenant(session, tenant_id)
    try:
        pii_data = decrypt_data(db_data, tenant.kms_key_name)
        logger.info("Decrypted token payload", extra={"token_id": token_id})
    except Exception as exc:
        logger.exception("Decryption failed for token", extra={"token_id": token_id})
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to decrypt token payload",
        ) from exc

    try:
        latest_version = get_key_metadata(tenant.kms_key_name)["latest_version"]
        if int(db_data.key_version) < latest_version:
            new_encrypted_dek, new_version = rewrap_dek(
                db_data.encrypted_dek, tenant.kms_key_name
            )
            updated = update_wrapped_dek(
                session,
                token_id=token_id,
                expected_version=db_data.key_version,
                encrypted_dek=new_encrypted_dek,
                key_version=new_version,
            )
            if updated:
                logger.info(
                    "Lazy-rewrapped DEK on read",
                    extra={
                        "token_id": token_id,
                        "from_version": db_data.key_version,
                        "to_version": new_version,
                    },
                )
    except Exception:
        logger.warning(
            "Lazy rewrap failed during read",
            extra={"token_id": token_id},
            exc_info=True,
        )

    return {
        "token_id": token_id,
        "pii_data": pii_data,
    }


def revoke_token_service(session, token_id, tenant_id):
    token = get_token(session, token_id, tenant_id)
    if token is None:
        logger.warning("Token revoke failed because token does not exist", extra={"token_id": token_id})
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Token not found")

    # the first revoke counts, so revoking again doesn't restart the retention window
    if token.revoked:
        return {"message": "token already revoked"}

    token.revoked = True
    token.revoked_at = utcnow()
    save_token(session, token)
    logger.info("Token revoked", extra={"token_id": token_id})
    return {"message": f"token: {token_id} revoked successfully"}


def unrevoke_token_service(session, token_id, tenant_id):
    token = get_token(session, token_id, tenant_id)
    if token is None:
        logger.warning("Token unrevoke failed because token does not exist", extra={"token_id": token_id})
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Token not found")

    if not token.revoked:
        return {"message": "token is not revoked"}

    token.revoked = False
    token.revoked_at = None
    save_token(session, token)
    logger.info("Token unrevoked", extra={"token_id": token_id})
    return {"message": f"token: {token_id} unrevoked successfully"}
