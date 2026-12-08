import requests
from dotenv import load_dotenv
import os

load_dotenv()

BAO_ADDR = os.getenv("BAO_ADDR")
ROOT_TOKEN = os.getenv("ROOT_TOKEN")
headers = {"X-Vault-Token": ROOT_TOKEN}


def create_key(key_name: str):
    url = f"{BAO_ADDR}/v1/transit/keys/{key_name}"
    print("BAO_ADDR:", BAO_ADDR)
    print("ROOT_TOKEN loaded:", bool(ROOT_TOKEN))
    print("Token matches expected:", ROOT_TOKEN == "s.iKPhpqbtoc9ivGIImD59L9F4")
    response = requests.post(url, headers=headers, json={"type": "aes256-gcm96"})
    if not response.ok:
        print("Status:", response.status_code)
        print("Error:", response.text)
    response.raise_for_status()
    return response.json()


def list_keys(key_name: str):
    url = f"{BAO_ADDR}/v1/transit/{key_name}"
    response = requests.get(url, headers=headers)
    response.raise_for_status()


def encrypt_dek(): ...
def decrypt_dek(): ...
def rewrap_dek(): ...
def rotate_key(): ...


createKey = create_key("testing")
print(createKey)
keys = list_keys("testing")
print(keys)
