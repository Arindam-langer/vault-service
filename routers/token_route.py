from fastapi import APIRouter, Depends, status
from db.database import get_session
from db.models import APIKey
from db.token_crud import Session
from helper.auth import require_permission
from models.models import PII_data, Permission
from services.token_service import (
    create_token_service,
    get_token_service,
    revoke_token_service,
)

# add prefix and tags in app router when making key version rotation
router = APIRouter(prefix="/token", tags=["TOKEN"])

# every route needs an api key with the right permission
# the tenant always comes from the key (caller.tenant_id), never from the request


@router.post(
    "/vault",
    status_code=status.HTTP_201_CREATED,
)
async def create_token(
    pii_data: PII_data,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_CREATE)),
):
    return create_token_service(
        session=session, pii_data=pii_data, tenant_id=caller.tenant_id
    )


@router.get("/vault/{token_id}")
async def get_token(
    token_id: str,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_READ)),
):
    return get_token_service(
        session=session, token_id=token_id, tenant_id=caller.tenant_id
    )


@router.delete("/vault/{token_id}")
async def delete_token(
    token_id: str,
    session: Session = Depends(get_session),
    caller: APIKey = Depends(require_permission(Permission.TOKENS_DELETE)),
):
    return revoke_token_service(
        session=session, token_id=token_id, tenant_id=caller.tenant_id
    )
