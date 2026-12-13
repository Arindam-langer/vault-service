from sqlmodel import Session, select

from .models import APIKey

"""
what the db side of api keys does (just talks to the db, no logic):
1. create a key row
2. get one key by id (for the PATCH / rotate / DELETE routes)
3. get one key by prefix (for the auth check, then verify the hash)
4. list all keys of a tenant (GET /v1/tenants/{tenant_id}/api-keys)
5. update a key (revoke, change perms, rotate). the service changes the fields, this saves them
no delete: revoke keeps the row so audit logs still make sense
"""


def create_apikey(session: Session, apikey: APIKey) -> APIKey:
    session.add(apikey)
    session.commit()
    session.refresh(apikey)
    return apikey


def get_apikey(session: Session, api_key_id: str) -> APIKey | None:
    statement = select(APIKey).where(APIKey.api_key_id == api_key_id)
    return session.exec(statement).first()


def get_apikey_by_prefix(session: Session, prefix: str) -> APIKey | None:
    statement = select(APIKey).where(APIKey.key_prefix == prefix)
    return session.exec(statement).first()


def list_apikeys(session: Session, tenant_id: str) -> list[APIKey]:
    statement = select(APIKey).where(APIKey.tenant_id == tenant_id)
    return list(session.exec(statement).all())


def update_apikey(session: Session, apikey: APIKey) -> APIKey:
    session.add(apikey)
    session.commit()
    session.refresh(apikey)
    return apikey
