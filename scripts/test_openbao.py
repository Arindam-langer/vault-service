import os

from helper.openbao import (
    create_key,
    decrypt_dek,
    enable_transit,
    encrypt_dek,
    get_key_metadata,
    rewrap_dek,
    rotate_key,
)


def main() -> None:
    key = "test-script-key"
    enable_transit()
    create_key(key)

    dek = os.urandom(32)
    ct, ver = encrypt_dek(dek, key_name=key)
    assert decrypt_dek(ct, key_name=key) == dek, "decrypt_dek failed"
    print(f"1. encrypt/decrypt OK (v{ver})")

    meta = rotate_key(key_name=key)
    assert meta["latest_version"] >= int(ver) + 1, "rotate_key did not bump version"
    assert decrypt_dek(ct, key_name=key) == dek, "old version decrypt failed after rotate"
    print(f"2. rotate_key OK (latest_version={meta['latest_version']})")

    new_ct, new_ver = rewrap_dek(ct, key_name=key)
    assert int(new_ver) == meta["latest_version"], "rewrap_dek version mismatch"
    assert decrypt_dek(new_ct, key_name=key) == dek, "rewrapped decrypt failed"
    print(f"3. rewrap_dek OK (v{ver} -> v{new_ver})")

    fetched = get_key_metadata(key_name=key)
    assert fetched["latest_version"] == meta["latest_version"]
    print("4. get_key_metadata OK")


if __name__ == "__main__":
    main()
