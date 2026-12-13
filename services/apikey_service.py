from fastapi import HTTPException, status
from sqlmodel import Session

from db.api_crud import (
    create_apikey,
    get_apikey,
    get_apikey_by_prefix,
    list_apikeys,
    update_apikey,
)
from db.models import APIKey
from db.tenant_crud import get_tenant
from helper.crypto import APIKEY_PREFIX_LEN, check_apikey, generate_apikey
from helper.helper import create_uuid, utcnow
from models.models import APIKeyReq, APIKeyRes, APIKeyStatus, Permission

# only the admin token calls these for now (it can do anything on any tenant)
# when api keys can call them too, add: tenant check (404) and "cant grant what you dont have" (D13)


def create_apikey_service(session: Session, tenant_id: str, data: APIKeyReq) -> APIKeyRes:
    if get_tenant(session, tenant_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found")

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


def list_apikeys_service(session: Session, tenant_id: str) -> list[APIKeyRes]:
    if get_tenant(session, tenant_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found")

    rows = list_apikeys(session, tenant_id)
    return [APIKeyRes.model_validate(row, from_attributes=True) for row in rows]


def revoke_apikey_service(session: Session, api_key_id: str) -> APIKeyRes:
    row = get_apikey(session, api_key_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="api key not found")

    row.status = APIKeyStatus.REVOKED.value
    row.revoked_at = utcnow()
    row.updated_at = utcnow()
    row = update_apikey(session, row)
    return APIKeyRes.model_validate(row, from_attributes=True)


def change_apikey_permission_service(
    session: Session, api_key_id: str, permissions: list[Permission]
) -> APIKeyRes:
    row = get_apikey(session, api_key_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="api key not found")
    if row.status == APIKeyStatus.REVOKED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="api key is revoked")

    row.permissions = [p.value for p in permissions]
    row.updated_at = utcnow()
    row = update_apikey(session, row)
    return APIKeyRes.model_validate(row, from_attributes=True)


def rotate_apikey_service(session: Session, api_key_id: str) -> APIKeyRes:
    # same key id and permissions, new secret. the old raw key stops working right away
    row = get_apikey(session, api_key_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="api key not found")
    if row.status == APIKeyStatus.REVOKED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="api key is revoked")

    raw_key, prefix, key_hash = generate_apikey()
    row.key_prefix = prefix
    row.key_hash = key_hash
    row.updated_at = utcnow()
    row = update_apikey(session, row)

    res = APIKeyRes.model_validate(row, from_attributes=True)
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
