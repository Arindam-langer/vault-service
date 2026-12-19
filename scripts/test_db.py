from sqlmodel import Session

from db.database import create_db_and_tables, engine
from db.token_crud import create_token, get_token, update_token
from helper.crypto import decrypt_data, encrypt_data
from models.models import PII_data, TokenColumn


def main() -> None:
    create_db_and_tables()
    payload = PII_data.model_validate({"name": "DB Test", "phone": "+91-9876543210"})
    token, token_id = encrypt_data(payload)

    with Session(engine) as session:
        created = create_token(session, token)
        assert created.token_id == token_id
        print(f"1. create_token OK ({token_id})")

        fetched = get_token(session, token_id)
        assert fetched is not None
        assert decrypt_data(fetched).model_dump() == payload.model_dump()
        print("2. get_token + decrypt OK")

        revoked = update_token(session, token_id, TokenColumn.REVOKED, True)
        assert revoked is not None and revoked.revoked is True
        print("3. revoke update_token OK")

        session.delete(revoked)
        session.commit()
        print("4. cleanup OK")


if __name__ == "__main__":
    main()
