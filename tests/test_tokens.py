from sqlmodel import Session

from conftest import TEST_KEY
from db.database import engine
from db.models import Token

SAMPLE_PII = {
    "name": "Test User",
    "email": "test.user@example.com",
    "phone": "+91-9000000000",
    "ssn": "123-45-6789",
}


def create(client, pii=SAMPLE_PII) -> str:
    res = client.post("/token/vault", json=pii)
    assert res.status_code == 201, res.text
    return res.json()["tokenId"]


def latest_key_version(client) -> int:
    res = client.get(f"/keys/{TEST_KEY}")
    assert res.status_code == 200, res.text
    return res.json()["latest_version"]


# --- create / read ---------------------------------------------------------


def test_create_then_read_returns_same_pii(client):
    token_id = create(client)

    res = client.get(f"/token/vault/{token_id}")

    assert res.status_code == 200
    assert res.json() == {"token_id": token_id, "pii_data": SAMPLE_PII}


def test_pii_is_not_stored_in_plaintext(client, get_row):
    token_id = create(client)

    row = get_row(token_id)

    stored = " ".join([row.ciphertext, row.encrypted_dek, row.iv, row.auth_tag])
    for value in SAMPLE_PII.values():
        assert value not in stored
    assert row.encrypted_dek.startswith("vault:v")  # DEK is wrapped by openbao


def test_swapped_row_does_not_decrypt_under_another_token_id(client):
    """Someone with db write access copies token B's crypto columns into token A's row.
    AAD (token_id bound into AES-GCM) must make reading A fail instead of returning B's PII."""
    a_id = create(client, {"email": "a@example.com"})
    b_id = create(client, {"email": "b@example.com"})

    with Session(engine) as s:
        a, b = s.get(Token, a_id), s.get(Token, b_id)
        for col in ("ciphertext", "iv", "auth_tag", "encrypted_dek", "key_version"):
            setattr(a, col, getattr(b, col))
        s.commit()

    res = client.get(f"/token/vault/{a_id}")

    assert res.status_code == 500
    assert "pii_data" not in res.json()
    assert "b@example.com" not in res.text


# --- revoke ----------------------------------------------------------------


def test_revoked_token_cannot_be_read(client):
    token_id = create(client)

    res = client.delete(f"/token/vault/{token_id}")
    assert res.status_code == 200

    res = client.get(f"/token/vault/{token_id}")
    # current behaviour: 409 "Token is already revoked"
    assert res.status_code == 409
    assert "pii_data" not in res.json()


# --- unknown tokens --------------------------------------------------------


def test_unknown_token_read_returns_404(client):
    res = client.get("/token/vault/token_does-not-exist")
    assert res.status_code == 404


def test_unknown_token_revoke_returns_404(client):
    res = client.delete("/token/vault/token_does-not-exist")
    assert res.status_code == 404


# --- key rotation ----------------------------------------------------------


def test_rotation_old_tokens_still_decrypt_new_tokens_use_new_version(client, get_row):
    old_id = create(client, {"email": "old@example.com"})
    before = latest_key_version(client)
    assert get_row(old_id).key_version == str(before)

    res = client.post(f"/keys/{TEST_KEY}/rotate")
    assert res.status_code == 200
    assert res.json()["latest_version"] == before + 1

    # new tokens are wrapped with the new version
    new_id = create(client, {"email": "new@example.com"})
    assert get_row(new_id).key_version == str(before + 1)

    # old token still decrypts after rotation
    res = client.get(f"/token/vault/{old_id}")
    assert res.status_code == 200
    assert res.json()["pii_data"] == {"email": "old@example.com"}


def test_reading_old_token_after_rotation_lazily_rewraps_it(client, get_row):
    token_id = create(client)
    before = latest_key_version(client)
    client.post(f"/keys/{TEST_KEY}/rotate")

    old_row = get_row(token_id)
    assert old_row.key_version == str(before)

    client.get(f"/token/vault/{token_id}")  # the read triggers the lazy rewrap

    new_row = get_row(token_id)
    assert new_row.key_version == str(before + 1)
    assert new_row.encrypted_dek.startswith(f"vault:v{before + 1}:")
    # only the DEK wrap changes, the PII ciphertext stays the same
    assert new_row.ciphertext == old_row.ciphertext
    assert new_row.iv == old_row.iv
    assert new_row.auth_tag == old_row.auth_tag
