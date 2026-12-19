import os
import secrets

from dotenv import load_dotenv
from fastapi import Depends, Header, HTTPException, status
from sqlmodel import Session

from db.audit_crud import create_audit_log
from db.database import get_session
from db.models import APIKey
from models.models import AuditOperation, AuditResult, Permission
from services.apikey_service import verify_apikey

load_dotenv()
ADMIN_TOKEN = os.getenv("VAULT_ADMIN_TOKEN")


def require_admin(x_admin_token: str | None = Header(default=None)) -> None:
    # the bootstrap admin token from .env (D9). only thing that can make tenants
    # compare_digest takes the same time for a close guess and a wrong one so timing tells nothing
    # missing header is a 401 too, not the 422 fastapi gives by default
    if (
        not ADMIN_TOKEN
        or not x_admin_token
        or not secrets.compare_digest(x_admin_token, ADMIN_TOKEN)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid admin token"
        )


def require_permission(needed: Permission, operation: AuditOperation):
    # caller: APIKey = Depends(require_permission(Permission.TOKENS_READ, AuditOperation.TOKENS_READ))

    def check(
        authorization: str | None = Header(default=None),
        session: Session = Depends(get_session),
    ) -> APIKey:
        # header looks like "Bearer vk_3302401e_Kr9x...", the word bearer can be any case
        scheme, _, raw_key = (authorization or "").partition(" ")
        row = None
        if scheme.lower() == "bearer" and raw_key:
            row = verify_apikey(session, raw_key)

        # same 401 for every bad key so nobody can tell a fake key from a revoked one
        # the header tells the client we want a bearer token
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid api key",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # key is real, now is it allowed to do this
        if needed.value not in row.permissions:
            create_audit_log(session, row, operation, None, AuditResult.DENIED)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="missing permission"
            )
        return row

    return check
