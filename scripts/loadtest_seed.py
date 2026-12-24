"""load test setup. runs inside the app container, against the vault_loadtest db.

makes one tenant (with its openbao key) and one api key with every token permission,
then stores N tokens straight through the real encryption code (not over http, so
seeding 20k tokens takes minutes, not hours). prints json for k6 to read.

    python -m scripts.loadtest_seed 20000 > seed.json
"""

import json
import sys
import time

from sqlmodel import Session

from db.database import create_db_and_tables, engine
from helper.crypto import encrypt_data
from models.models import APIKeyReq, PII_data, TenantReq
from services.apikey_service import create_apikey_service
from services.tenant_service import create_tenant_service


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    create_db_and_tables()
    with Session(engine) as s:
        tenant = create_tenant_service(s, TenantReq(tenant_name="loadtest"))
        key = create_apikey_service(
            s,
            tenant.tenant_id,
            APIKeyReq(
                key_name="loadtest",
                permissions=["tokens:create", "tokens:read", "tokens:revoke", "encryption:rotate", "logs:read"],
            ),
        )

        ids = []
        t0 = time.perf_counter()
        for i in range(n):
            pii = PII_data.model_validate({"name": f"User {i}", "email": f"user{i}@example.com", "ssn": f"123-45-{i % 10000:04d}"})
            token = encrypt_data(pii, tenant.tenant_id, tenant.kms_key_name)
            s.add(token)
            ids.append(token.token_id)
            if i % 500 == 499:
                s.commit()
        s.commit()
        took = time.perf_counter() - t0

    print(json.dumps({
        "tenant_id": tenant.tenant_id,
        "kms_key_name": tenant.kms_key_name,
        "api_key": key.api_key,
        "token_ids": ids[:2000],  # k6 reads from these
        "seeded": n,
        "seed_seconds": round(took, 1),
    }))


if __name__ == "__main__":
    main()
