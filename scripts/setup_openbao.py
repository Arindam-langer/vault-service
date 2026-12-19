from helper.openbao import DEFAULT_KEY, create_key, enable_transit, get_key_metadata


def main() -> None:
    enable_transit()
    create_key(DEFAULT_KEY)
    meta = get_key_metadata(DEFAULT_KEY)
    print(f"OpenBao ready: key={meta['name']} latest_version={meta['latest_version']} type={meta['type']}")


if __name__ == "__main__":
    main()
