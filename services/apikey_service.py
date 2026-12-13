from fastapi import HTTPException, status
from sqlmodel import Session

from db.api_crud import create_apikey, get_apikey, get_apikey_by_prefix, list_apikeys, update_apikey
from db.models import APIKey
from db.tenant_crud import get_tenant
from helper.crypto import APIKEY_PREFIX_LEN, check_apikey, generate_apikey
from helper.helper import create_uuid, utcnow
from models.models import APIKeyReq, APIKeyRes, APIKeyStatus, Permission


def create_apikey_service(
    session: Session,
    tenant_id: str,
    data: APIKeyReq,
    caller_permissions: set[Permission],
) -> APIKeyRes:
    if get_tenant(session, tenant_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found"
        )

    # a key can only hand out permissions it already has
    if not set(data.permissions) <= caller_permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="can't grant permissions you don't have",
        )

    raw_key, prefix, key_hash = generate_apikey()
    row = APIKey(
        api_key_id=create_uuid("key"),
        tenant_id=tenant_id,
        key_name=data.key_name,
        key_prefix=prefix,
        key_hash=key_hash,
        permissions=[p.value for p in data.permissions],
        expires_at=data.expires_at,
    )
    row = create_apikey(session, row)

    res = APIKeyRes.model_validate(row, from_attributes=True)
    res.api_key = raw_key  # the only time the raw key is ever shown
    return res


def _to_res(row: APIKey) -> APIKeyRes:
    return APIKeyRes.model_validate(row, from_attributes=True)


def _get_owned_key(session: Session, api_key_id: str, caller_tenant_id: str | None) -> APIKey:
    """caller_tenant_id=None means the admin token (can see every tenant).
    another tenant's key gives 404, not 403, so we don't leak that it exists."""
    row = get_apikey(session, api_key_id)
    if row is None or (caller_tenant_id is not None and row.tenant_id != caller_tenant_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="api key not found")
    return row


def _ensure_active(row: APIKey) -> None:
    if row.status == APIKeyStatus.REVOKED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="api key is revoked")


def list_apikeys_service(session: Session, tenant_id: str) -> list[APIKeyRes]:
    if get_tenant(session, tenant_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found")
    return [_to_res(row) for row in list_apikeys(session, tenant_id)]


def revoke_apikey_service(
    session: Session, api_key_id: str, caller_tenant_id: str | None
) -> APIKeyRes:
    row = _get_owned_key(session, api_key_id, caller_tenant_id)
    if row.status == APIKeyStatus.REVOKED:
        return _to_res(row)  # revoking twice is fine, nothing changes
    now = utcnow()
    row.status = APIKeyStatus.REVOKED.value
    row.revoked_at = now
    row.updated_at = now
    return _to_res(update_apikey(session, row))


def change_apikey_permission_service(
    session: Session,
    api_key_id: str,
    permissions: list[Permission],
    caller_permissions: set[Permission],
    caller_tenant_id: str | None,
) -> APIKeyRes:
    row = _get_owned_key(session, api_key_id, caller_tenant_id)
    _ensure_active(row)
    if not set(permissions) <= caller_permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="can't grant permissions you don't have",
        )
    row.permissions = [p.value for p in permissions]  # new list, so sqlalchemy sees the change
    row.updated_at = utcnow()
    return _to_res(update_apikey(session, row))


def rotate_apikey_service(
    session: Session, api_key_id: str, caller_tenant_id: str | None
) -> APIKeyRes:
    """same key id and permissions, new secret. the old raw key stops working right away."""
    row = _get_owned_key(session, api_key_id, caller_tenant_id)
    _ensure_active(row)
    raw_key, prefix, key_hash = generate_apikey()
    row.key_prefix = prefix
    row.key_hash = key_hash
    row.updated_at = utcnow()
    res = _to_res(update_apikey(session, row))
    res.api_key = raw_key  # shown once, same as create
    return res


def verify_apikey(session: Session, raw_key: str) -> APIKey | None:
    # find the row by prefix, then check the full key against its hash (salted, so we cant just search the hash)
    # no dummy hash and no last_used_at, see D15 in SPEC
    # gives back the row if the key is good, None if its fake, revoked or expired
    row = get_apikey_by_prefix(session, raw_key[:APIKEY_PREFIX_LEN])
    if row is None or not check_apikey(row.key_hash, raw_key):
        return None
    if row.status != APIKeyStatus.ACTIVE:
        return None
    if row.expires_at is not None and row.expires_at <= utcnow():
        return None
    return row
