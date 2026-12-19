from helper.crypto import decrypt_data, encrypt_data
from models.models import PII_data


def main() -> None:
    payload = PII_data.model_validate({"name": "Arindam", "email": "test@example.com"})
    token, token_id = encrypt_data(payload)
    assert token.token_id == token_id
    out = decrypt_data(token)
    assert out.model_dump() == payload.model_dump(), "decrypted payload mismatch"
    print(f"crypto OK: token_id={token_id} key_version={token.key_version}")


if __name__ == "__main__":
    main()
