import base64
import json
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from db.models import Token
from helper.openbao import decrypt_dek, encrypt_dek
from helper.helper import create_uuid
from models.models import PII_data

APIKEY_PREFIX_LEN = 11  # "vk_" + 8 hex chars
_hasher = PasswordHasher()

def encrypt_data(data: PII_data) -> Token:
    token_id = create_uuid("token")
    plaintext = json.dumps(data.model_dump(mode="json")).encode("utf-8")

    dek = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    encrypted = AESGCM(dek).encrypt(iv, plaintext, token_id.encode("utf-8"))
    ciphertext = encrypted[:-16]
    auth_tag = encrypted[-16:]
    # encrypt the dek
    encrypted_dek, key_version = encrypt_dek(dek)

    encrypted_data = Token(
        token_id=token_id,
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
        auth_tag=base64.b64encode(auth_tag).decode("ascii"),
        iv=base64.b64encode(iv).decode("ascii"),
        encrypted_dek=encrypted_dek,
        key_version=key_version,
    )
    return encrypted_data


def decrypt_data(token: Token) -> PII_data:
    ciphertext = base64.b64decode(token.ciphertext)
    auth_tag = base64.b64decode(token.auth_tag)
    iv = base64.b64decode(token.iv)

    dek = decrypt_dek(token.encrypted_dek)
    plaintext = AESGCM(dek).decrypt(
        iv, ciphertext + auth_tag, token.token_id.encode("utf-8")
    )

    pii = json.loads(plaintext.decode("utf-8"))
    return PII_data.model_validate(pii)

def generate_apikey() -> tuple[str, str, str]:
    """returns (raw_key, prefix, key_hash).
    raw key is shown once, prefix is stored to find the row, hash is argon2id (salted)."""
    prefix = "vk_" + secrets.token_hex(4)
    raw_key = f"{prefix}_{secrets.token_urlsafe(32)}"
    return raw_key, prefix, _hasher.hash(raw_key)


def check_apikey(key_hash: str, raw_key: str) -> bool:
    # argon2 pulls the salt out of the stored hash, hashes the raw key with it and compares
    # it throws on a mismatch instead of giving False so we catch it here
    try:
        return _hasher.verify(key_hash, raw_key)
    except VerifyMismatchError:
        return False

