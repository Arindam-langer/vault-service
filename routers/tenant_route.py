from fastapi import APIRouter, Depends, status
from sqlmodel import Session

from db.database import get_session
from helper.auth import require_admin
from models.models import TenantReq, TenantRes
from services.tenant_service import (
    create_tenant_service,
    get_tenant_service,
    list_tenants_service,
)

# tenants are admin token only, for good (D9, D13). api keys never create or list tenants.
router = APIRouter(prefix="/v1/tenants", tags=["TENANTS"], dependencies=[Depends(require_admin)])

# plain def: openbao call and db calls block


@router.post("", status_code=status.HTTP_201_CREATED, response_model=TenantRes)
def create_tenant(data: TenantReq, session: Session = Depends(get_session)):
    return create_tenant_service(session, data)


@router.get("", response_model=list[TenantRes])
def list_tenants(session: Session = Depends(get_session)):
    return list_tenants_service(session)


@router.get("/{tenant_id}", response_model=TenantRes)
def get_tenant(tenant_id: str, session: Session = Depends(get_session)):
    return get_tenant_service(session, tenant_id)
