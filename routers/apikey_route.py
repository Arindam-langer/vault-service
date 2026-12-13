from fastapi import APIRouter, Body, Depends, status
from sqlmodel import Session

from db.database import get_session
from helper.auth import require_admin
from models.models import APIKeyReq, APIKeyRes, Permission
from services.apikey_service import (
    change_apikey_permission_service,
    create_apikey_service,
    list_apikeys_service,
    revoke_apikey_service,
    rotate_apikey_service,
)

# admin token only for now
# later: admin token OR an api key with keys:read / keys:manage
router = APIRouter(prefix="/v1", tags=["API_KEYS"], dependencies=[Depends(require_admin)])

# plain def, not async: argon2 is slow on purpose and the db calls block.
# fastapi runs plain def routes in a thread so they dont freeze other requests.
# response_model=APIKeyRes makes sure key_hash never goes out


@router.post(
    "/tenants/{tenant_id}/api-keys",
    status_code=status.HTTP_201_CREATED,
    response_model=APIKeyRes,
    response_model_exclude_none=True,
)
def create_apikey(tenant_id: str, data: APIKeyReq, session: Session = Depends(get_session)):
    return create_apikey_service(session, tenant_id, data)


@router.get(
    "/tenants/{tenant_id}/api-keys",
    response_model=list[APIKeyRes],
    response_model_exclude_none=True,
)
def list_apikeys(tenant_id: str, session: Session = Depends(get_session)):
    return list_apikeys_service(session, tenant_id)


@router.patch(
    "/api-keys/{api_key_id}/permissions",
    response_model=APIKeyRes,
    response_model_exclude_none=True,
)
def change_permissions(
    api_key_id: str,
    permissions: list[Permission] = Body(embed=True, min_length=1),
    session: Session = Depends(get_session),
):
    return change_apikey_permission_service(session, api_key_id, permissions)


@router.post(
    "/api-keys/{api_key_id}/rotate",
    response_model=APIKeyRes,
    response_model_exclude_none=True,
)
def rotate_apikey(api_key_id: str, session: Session = Depends(get_session)):
    return rotate_apikey_service(session, api_key_id)


@router.delete(
    "/api-keys/{api_key_id}",
    response_model=APIKeyRes,
    response_model_exclude_none=True,
)
def revoke_apikey(api_key_id: str, session: Session = Depends(get_session)):
    return revoke_apikey_service(session, api_key_id)
