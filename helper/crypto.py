import base64
import hashlib
import hmac
import json
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from db.models import Token
from helper.helper import create_uuid
from helper.openbao import decrypt_dek, encrypt_dek
from models.models import PII_data

APIKEY_PREFIX_LEN = 11  # "vk_" + 8 hex chars

def _aad(tenant_id: str, token_id: str) -> bytes:
    # ties the ciphertext to this tenant + this token (D8)
    # copy a row to another token or tenant and decrypt fails
    return f"{tenant_id}:{token_id}".encode("utf-8")


def encrypt_data(data: PII_data, tenant_id: str, key_name: str) -> Token:
    # key_name is the tenant's own master key in openbao (tenant.kms_key_name)
    token_id = create_uuid("token")
    plaintext = json.dumps(data.model_dump(mode="json")).encode("utf-8")

    dek = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    encrypted = AESGCM(dek).encrypt(iv, plaintext, _aad(tenant_id, token_id))
    ciphertext = encrypted[:-16]
    auth_tag = encrypted[-16:]
    # encrypt the dek with the tenant's master key
    encrypted_dek, key_version = encrypt_dek(dek, key_name)

    encrypted_data = Token(
        token_id=token_id,
        tenant_id=tenant_id,
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
        auth_tag=base64.b64encode(auth_tag).decode("ascii"),
        iv=base64.b64encode(iv).decode("ascii"),
        encrypted_dek=encrypted_dek,
        key_version=key_version,
    )
    return encrypted_data


def decrypt_data(token: Token, key_name: str) -> PII_data:
    ciphertext = base64.b64decode(token.ciphertext)
    auth_tag = base64.b64decode(token.auth_tag)
    iv = base64.b64decode(token.iv)

    dek = decrypt_dek(token.encrypted_dek, key_name)
    plaintext = AESGCM(dek).decrypt(
        iv, ciphertext + auth_tag, _aad(token.tenant_id, token.token_id)
    )

    pii = json.loads(plaintext.decode("utf-8"))
    return PII_data.model_validate(pii)

def _hash_apikey(raw_key: str) -> str:
    # sha-256, not argon2: the key is 32 random bytes (256 bits), so there is nothing to guess
    # and a slow hash adds no safety. argon2 cost ~150ms + 64MB per request (load test dec 24)
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_apikey() -> tuple[str, str, str]:
    """returns (raw_key, prefix, key_hash).
    raw key is shown once, prefix is stored to find the row, hash is sha-256 of the raw key."""
    prefix = "vk_" + secrets.token_hex(4)
    raw_key = f"{prefix}_{secrets.token_urlsafe(32)}"
    return raw_key, prefix, _hash_apikey(raw_key)


def check_apikey(key_hash: str, raw_key: str) -> bool:
    # compare_digest takes the same time whether the hashes differ early or late
    return hmac.compare_digest(key_hash, _hash_apikey(raw_key))

