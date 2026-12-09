import base64
import os

import requests
from dotenv import load_dotenv

load_dotenv()

BAO_ADDR = (os.getenv("BAO_ADDR")).rstrip("/")
ROOT_TOKEN = os.getenv("ROOT_TOKEN") or ""
DEFAULT_KEY = os.getenv("BAO_KEY_NAME") or "vault-master-key"
TIMEOUT = 5.0

_session = requests.Session()
_session.headers.update({"X-Vault-Token": ROOT_TOKEN})


def _url(path: str) -> str:
    if not BAO_ADDR or not ROOT_TOKEN:
        raise ValueError("BAO_ADDR and ROOT_TOKEN must be set")
    return f"{BAO_ADDR}/v1/{path.lstrip('/')}"


def parse_key_version(ciphertext: str) -> str:
    parts = ciphertext.split(":", 2)
    if len(parts) != 3 or not parts[1].startswith("v") or not parts[1][1:].isdigit():
        raise ValueError(f"Invalid OpenBao ciphertext: {ciphertext!r}")
    return parts[1][1:]


def enable_transit() -> None:
    res = _session.post(
        _url("sys/mounts/transit"),
        json={"type": "transit"},
        timeout=TIMEOUT,
    )
    if res.status_code == 400 and "already in use" in res.text:
        return
    res.raise_for_status()


def create_key(key_name: str = DEFAULT_KEY) -> None:
    res = _session.post(
        _url(f"transit/keys/{key_name}"),
        json={"type": "aes256-gcm96"},
        timeout=TIMEOUT,
    )
    res.raise_for_status()


def encrypt_dek(dek: bytes, key_name: str = DEFAULT_KEY) -> tuple[str, str]:
    res = _session.post(
        _url(f"transit/encrypt/{key_name}"),
        json={"plaintext": base64.b64encode(dek).decode("ascii")},
        timeout=TIMEOUT,
    )
    res.raise_for_status()
    ciphertext = res.json()["data"]["ciphertext"]
    return ciphertext, parse_key_version(ciphertext)


def decrypt_dek(encrypted_dek: str, key_name: str = DEFAULT_KEY) -> bytes:
    res = _session.post(
        _url(f"transit/decrypt/{key_name}"),
        json={"ciphertext": encrypted_dek},
        timeout=TIMEOUT,
    )
    res.raise_for_status()
    return base64.b64decode(res.json()["data"]["plaintext"])


def rewrap_dek(encrypted_dek: str, key_name: str = DEFAULT_KEY) -> tuple[str, str]:
    res = _session.post(
        _url(f"transit/rewrap/{key_name}"),
        json={"ciphertext": encrypted_dek},
        timeout=TIMEOUT,
    )
    res.raise_for_status()
    ciphertext = res.json()["data"]["ciphertext"]
    return ciphertext, parse_key_version(ciphertext)


def rotate_key(key_name: str = DEFAULT_KEY) -> dict:
    res = _session.post(_url(f"transit/keys/{key_name}/rotate"), timeout=TIMEOUT)
    res.raise_for_status()
    return get_key_metadata(key_name)


def get_key_metadata(key_name: str = DEFAULT_KEY) -> dict:
    res = _session.get(_url(f"transit/keys/{key_name}"), timeout=TIMEOUT)
    res.raise_for_status()
    return res.json()["data"]


def set_min_decryption_version(min_version: int, key_name: str = DEFAULT_KEY) -> dict:
    res = _session.post(
        _url(f"transit/keys/{key_name}/config"),
        json={"min_decryption_version": min_version},
        timeout=TIMEOUT,
    )
    res.raise_for_status()
    return get_key_metadata(key_name)
