from sqlmodel import Session, select, update
from .models import Token
from models.models import TokenColumn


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
) -> Token | None:
    statement = select(Token).where(Token.token_id == token_id)
    return session.exec(statement).first()


def update_token(
    session: Session,
    token_id: str,
    column: TokenColumn,
    value,
) -> Token | None:
    token = get_token(session, token_id)

    if token is None:
        return None

    setattr(token, column.value, value)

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
