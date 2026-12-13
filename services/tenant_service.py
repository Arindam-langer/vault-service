import logging

import requests
from fastapi import HTTPException, status
from sqlmodel import Session

from db.models import Tenant
from db.tenant_crud import create_tenant, get_tenant, list_tenants
from helper.helper import create_uuid
from helper.openbao import create_key
from models.models import TenantReq, TenantRes

logger = logging.getLogger(__name__)


def create_tenant_service(session: Session, data: TenantReq) -> TenantRes:
    tenant_id = create_uuid("tnt")
    kms_key_name = f"tenant-{tenant_id}"  # D14

    # openbao key first, then the row. if the row fails we're left with an unused key (harmless).
    # the other order could leave a tenant with no key, which breaks every token call for it.
    try:
        create_key(key_name=kms_key_name)
    except requests.RequestException as exc:
        logger.exception("Failed to create tenant key in OpenBao", extra={"tenant_id": tenant_id})
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="failed to create tenant key"
        ) from exc

    row = Tenant(tenant_id=tenant_id, tenant_name=data.tenant_name, kms_key_name=kms_key_name)
    row = create_tenant(session, row)
    return TenantRes.model_validate(row, from_attributes=True)


def get_tenant_service(session: Session, tenant_id: str) -> TenantRes:
    row = get_tenant(session, tenant_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found")
    return TenantRes.model_validate(row, from_attributes=True)


def list_tenants_service(session: Session) -> list[TenantRes]:
    rows = list_tenants(session)
    return [TenantRes.model_validate(row, from_attributes=True) for row in rows]
