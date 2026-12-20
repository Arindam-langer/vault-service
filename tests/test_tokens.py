from sqlmodel import Session

from db.database import engine
from db.models import Token
from helper.openbao import rotate_key

SAMPLE_PII = {
    "name": "Test User",
    "email": "test.user@example.com",
    "phone": "+91-9000000000",
    "ssn": "123-45-6789",
}


def create(client, tenant, pii=SAMPLE_PII) -> str:
    res = client.post("/token/vault", json=pii, headers=tenant["headers"])
    assert res.status_code == 201, res.text
    return res.json()["tokenId"]


def read(client, tenant, token_id):
    return client.get(f"/token/vault/{token_id}", headers=tenant["headers"])


def latest_key_version(client, tenant) -> int:
    res = client.get("/v1/encryption-keys", headers=tenant["headers"])
    assert res.status_code == 200, res.text
    return res.json()["latest_version"]


def rotate(client, tenant) -> dict:
    res = client.post("/v1/encryption-keys/rotate", headers=tenant["headers"])
    assert res.status_code == 200, res.text
    return res.json()


# --- create / read ---------------------------------------------------------


def test_create_then_read_returns_same_pii(client, tenant_a):
    token_id = create(client, tenant_a)

    res = read(client, tenant_a, token_id)

    assert res.status_code == 200
    assert res.json() == {"token_id": token_id, "pii_data": SAMPLE_PII}


def test_pii_is_not_stored_in_plaintext(client, tenant_a, get_row):
    token_id = create(client, tenant_a)

    row = get_row(token_id)

    stored = " ".join([row.ciphertext, row.encrypted_dek, row.iv, row.auth_tag])
    for value in SAMPLE_PII.values():
        assert value not in stored
    assert row.encrypted_dek.startswith("vault:v")  # DEK is wrapped by openbao


def test_swapped_row_does_not_decrypt_under_another_token_id(client, tenant_a):
    """Someone with db write access copies token B's crypto columns into token A's row.
    AAD (token_id bound into AES-GCM) must make reading A fail instead of returning B's PII."""
    a_id = create(client, tenant_a, {"email": "a@example.com"})
    b_id = create(client, tenant_a, {"email": "b@example.com"})

    with Session(engine) as s:
        a, b = s.get(Token, a_id), s.get(Token, b_id)
        for col in ("ciphertext", "iv", "auth_tag", "encrypted_dek", "key_version"):
            setattr(a, col, getattr(b, col))
        s.commit()

    res = read(client, tenant_a, a_id)

    assert res.status_code == 500
    assert "pii_data" not in res.json()
    assert "b@example.com" not in res.text


# --- auth ------------------------------------------------------------------


def test_no_api_key_gets_401(client, tenant_a):
    token_id = create(client, tenant_a)

    assert client.post("/token/vault", json=SAMPLE_PII).status_code == 401
    assert client.get(f"/token/vault/{token_id}").status_code == 401
    assert client.post("/v1/encryption-keys/rotate").status_code == 401


# --- tenant isolation ------------------------------------------------------


def test_tenant_b_cannot_read_or_revoke_tenant_a_token(client, tenant_a, tenant_b):
    token_id = create(client, tenant_a)

    # looks like it doesn't exist, so B can't even tell the token is real
    assert read(client, tenant_b, token_id).status_code == 404
    res = client.delete(f"/token/vault/{token_id}", headers=tenant_b["headers"])
    assert res.status_code == 404

    # still fine for A
    assert read(client, tenant_a, token_id).status_code == 200


def test_row_moved_to_another_tenant_does_not_decrypt(client, tenant_a, tenant_b):
    """Someone with db write access changes A's token to belong to tenant B.
    B's master key can't unwrap A's DEK, and tenant_id is in the AAD, so the read fails."""
    token_id = create(client, tenant_a, {"email": "a@example.com"})

    with Session(engine) as s:
        s.get(Token, token_id).tenant_id = tenant_b["tenant_id"]
        s.commit()

    res = read(client, tenant_b, token_id)

    assert res.status_code == 500
    assert "a@example.com" not in res.text


def test_each_tenant_has_its_own_master_key(client, tenant_a, tenant_b):
    assert tenant_a["kms_key_name"] != tenant_b["kms_key_name"]

    a_before = latest_key_version(client, tenant_a)
    b_before = latest_key_version(client, tenant_b)

    rotate(client, tenant_b)

    # rotating B's key doesn't touch A's
    assert latest_key_version(client, tenant_a) == a_before
    assert latest_key_version(client, tenant_b) == b_before + 1


# --- revoke ----------------------------------------------------------------


def test_revoked_token_cannot_be_read(client, tenant_a):
    token_id = create(client, tenant_a)

    res = client.delete(f"/token/vault/{token_id}", headers=tenant_a["headers"])
    assert res.status_code == 200

    res = read(client, tenant_a, token_id)
    # current behaviour: 409 "Token is already revoked"
    assert res.status_code == 409
    assert "pii_data" not in res.json()


def test_revoke_sets_revoked_at_and_second_revoke_keeps_it(client, tenant_a, get_row):
    token_id = create(client, tenant_a)
    client.delete(f"/token/vault/{token_id}", headers=tenant_a["headers"])
    first_revoked_at = get_row(token_id).revoked_at
    assert first_revoked_at is not None

    res = client.delete(f"/token/vault/{token_id}", headers=tenant_a["headers"])

    assert res.status_code == 200
    assert res.json() == {"message": "token already revoked"}
    assert get_row(token_id).revoked_at == first_revoked_at


def test_unrevoke_makes_token_readable_again(client, tenant_a, get_row):
    token_id = create(client, tenant_a)
    client.delete(f"/token/vault/{token_id}", headers=tenant_a["headers"])

    res = client.post(f"/token/vault/{token_id}/unrevoke", headers=tenant_a["headers"])

    assert res.status_code == 200
    assert read(client, tenant_a, token_id).status_code == 200
    row = get_row(token_id)
    assert row.revoked is False
    assert row.revoked_at is None


def test_unrevoke_active_token_says_not_revoked(client, tenant_a):
    token_id = create(client, tenant_a)

    res = client.post(f"/token/vault/{token_id}/unrevoke", headers=tenant_a["headers"])

    assert res.status_code == 200
    assert res.json() == {"message": "token is not revoked"}


def test_tenant_b_cannot_unrevoke_tenant_a_token(client, tenant_a, tenant_b):
    token_id = create(client, tenant_a)
    client.delete(f"/token/vault/{token_id}", headers=tenant_a["headers"])

    res = client.post(f"/token/vault/{token_id}/unrevoke", headers=tenant_b["headers"])

    assert res.status_code == 404


# --- unknown tokens --------------------------------------------------------


def test_unknown_token_read_returns_404(client, tenant_a):
    assert read(client, tenant_a, "token_does-not-exist").status_code == 404


def test_unknown_token_revoke_returns_404(client, tenant_a):
    res = client.delete("/token/vault/token_does-not-exist", headers=tenant_a["headers"])
    assert res.status_code == 404


def test_unknown_token_unrevoke_returns_404(client, tenant_a):
    res = client.post("/token/vault/token_does-not-exist/unrevoke", headers=tenant_a["headers"])
    assert res.status_code == 404


# --- key rotation ----------------------------------------------------------


def test_rotation_old_tokens_still_decrypt_new_tokens_use_new_version(client, tenant_a, get_row):
    old_id = create(client, tenant_a, {"email": "old@example.com"})
    before = latest_key_version(client, tenant_a)
    assert get_row(old_id).key_version == str(before)

    assert rotate(client, tenant_a)["latest_version"] == before + 1

    # new tokens are wrapped with the new version
    new_id = create(client, tenant_a, {"email": "new@example.com"})
    assert get_row(new_id).key_version == str(before + 1)

    # old token still decrypts after rotation
    res = read(client, tenant_a, old_id)
    assert res.status_code == 200
    assert res.json()["pii_data"] == {"email": "old@example.com"}


def test_reading_old_token_after_rotation_lazily_rewraps_it(client, tenant_a, get_row):
    token_id = create(client, tenant_a)
    before = latest_key_version(client, tenant_a)
    # rotate in openbao directly, not through the route, so the rewrap worker doesn't run
    # and the token is still on the old version (like one the worker hasn't reached yet)
    rotate_key(tenant_a["kms_key_name"])

    old_row = get_row(token_id)
    assert old_row.key_version == str(before)

    read(client, tenant_a, token_id)  # the read triggers the lazy rewrap

    new_row = get_row(token_id)
    assert new_row.key_version == str(before + 1)
    assert new_row.encrypted_dek.startswith(f"vault:v{before + 1}:")
    # only the DEK wrap changes, the PII ciphertext stays the same
    assert new_row.ciphertext == old_row.ciphertext
    assert new_row.iv == old_row.iv
    assert new_row.auth_tag == old_row.auth_tag
