from sqlalchemy import Integer, cast, func
from sqlmodel import Session, select, update

from .models import Token


def create_token(
    session: Session,
    token: Token,
) -> Token:
    session.add(token)
    session.commit()
    session.refresh(token)
    return token


def get_token(
    session: Session,
    token_id: str,
    tenant_id: str,
) -> Token | None:
    # filter by tenant too, so another tenant's token just looks like it doesnt exist
    statement = select(Token).where(
        Token.token_id == token_id, Token.tenant_id == tenant_id
    )
    return session.exec(statement).first()


def save_token(session: Session, token: Token) -> Token:
    session.add(token)
    session.commit()
    session.refresh(token)
    return token


def update_wrapped_dek(
    session: Session,
    token_id: str,
    expected_version: str,
    encrypted_dek: str,
    key_version: str,
) -> bool:
    statement = (
        update(Token)
        .where(Token.token_id == token_id, Token.key_version == expected_version)
        .values(encrypted_dek=encrypted_dek, key_version=key_version)
    )
    result = session.exec(statement)
    session.commit()
    return result.rowcount == 1



# key_version is stored as text, so cast it. as text "10" < "9"
def list_tokens_below_version(session: Session, tenant_id: str, version: int, limit: int) -> list[Token]:
    statement = (
        select(Token)
        .where(Token.tenant_id == tenant_id, cast(Token.key_version, Integer) < version)
        .limit(limit)
    )
    return list(session.exec(statement).all())


def count_tokens_below_version(session: Session, tenant_id: str, version: int) -> int:
    statement = (
        select(func.count())
        .select_from(Token)
        .where(Token.tenant_id == tenant_id, cast(Token.key_version, Integer) < version)
    )
    return session.exec(statement).one()
