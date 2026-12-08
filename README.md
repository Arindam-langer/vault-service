# Vault Service

A multi-tenant tokenization service for PII. Callers send sensitive JSON, the vault stores it encrypted and returns a token ID. The token ID is safe to store in other services' databases. The real data only comes back through the vault.

## Why

Microservices shouldn't each store raw PII (names, emails, SSNs). Keeping it in one service with envelope encryption shrinks the attack surface, keeps access control and tenant isolation in one place, and makes GDPR/CCPA deletion a single operation.

## How encryption works

Every record gets its own key, and only that key is wrapped by the tenant's master key in OpenBao:

1. Accept any JSON payload and serialize it to UTF-8 bytes.
2. Generate a random 256-bit data key (DEK) and a random 96-bit IV for this record.
3. Encrypt the payload with AES-256-GCM using `AAD = token_id + tenant_id + key_version` to produce ciphertext and a 16-byte auth tag. Binding AAD prevents ciphertext from being swapped between rows or tenants.
4. Wrap the DEK with the tenant's master key in OpenBao Transit (the master key never leaves OpenBao).
5. Store ciphertext, auth tag, IV, wrapped DEK, and `key_version` in PostgreSQL. Return an opaque `token_<uuid>` ID.

Decryption reverses this: OpenBao picks the matching key version from the wrapped DEK, unwraps it, and AES-256-GCM decrypts and verifies the payload and AAD.

## Key rotation

Because the master key only wraps DEKs, rotating it never touches the PII ciphertext, IV, or auth tag:

- New writes wrap DEKs with the latest active key version in OpenBao.
- Existing tokens stay decryptable with their original key version.
- A background worker rewraps older DEKs onto the latest key version against a rotation snapshot.
- Reads also lazily rewrap older DEKs on the fly during `GET`.
- Updates check the previously read `key_version` (optimistic concurrency) and update `encrypted_dek` and `key_version` together so background workers and read requests don't overwrite each other.
- Once migration and backup retention finish, older key versions are retired and trimmed via OpenBao's minimum decryption version.

## Multi-tenancy, auth, and deletion

- Requests resolve their tenant from an Argon2id-hashed API key, never from a caller-supplied `tenant_id`.
- API keys carry scoped permissions (`tokens:create`, `tokens:read`, `tokens:delete`, `logs:read`, and key/admin permissions).
- Token and key operations are automatically written to a tenant-scoped audit log.
- Deleting a token soft-revokes it immediately (blocking reads) and schedules a crypto-shred job to destroy `encrypted_dek` after the retention window, making the PII unrecoverable while keeping the audit row intact.

## API

All `/v1` endpoints require a valid API key with the right permission, except initial tenant bootstrap.

| Category   | Method   | Endpoint                                              | Description                                  |
| ---------- | -------- | ----------------------------------------------------- | -------------------------------------------- |
| Health     | `GET`    | `/healthz`                                            | Health check (`204 No Content`)              |
| Tokens     | `POST`   | `/v1/tokens`                                          | Tokenize any JSON PII payload                |
|            | `GET`    | `/v1/tokens/{token_id}`                               | Detokenize and return PII (with lazy rewrap) |
|            | `DELETE` | `/v1/tokens/{token_id}`                               | Soft-revoke token for scheduled crypto-shred |
|            | `POST`   | `/v1/tokens/batch`                                    | Batch tokenize and detokenize                |
| Keys       | `POST`   | `/v1/tenants/{tenant_id}/encryption-keys/rotate`      | Rotate tenant master key in OpenBao          |
|            | `POST`   | `/v1/tenants/{tenant_id}/encryption-keys/{id}/retire` | Retire old master key version                |
| Tenants    | `POST`   | `/v1/tenants`                                         | Create tenant and provision OpenBao key      |
|            | `DELETE` | `/v1/tenants/{tenant_id}`                             | Offboard tenant and purge keys/tokens        |
| API keys   | `POST`   | `/v1/tenants/{tenant_id}/api-keys`                    | Create scoped API key                        |
|            | `GET`    | `/v1/tenants/{tenant_id}/api-keys`                    | List API key metadata                        |
|            | `PATCH`  | `/v1/api-keys/{api_key_id}/permissions`               | Update key permissions                       |
|            | `POST`   | `/v1/api-keys/{api_key_id}/rotate`                    | Rotate API key                               |
|            | `DELETE` | `/v1/api-keys/{api_key_id}`                           | Revoke API key                               |
| Audit logs | `GET`    | `/v1/audit-logs`                                      | Query tenant-scoped audit events             |

## Tech stack

- Python 3.13+, FastAPI, Pydantic, `cryptography`
- OpenBao Transit Secrets Engine
- PostgreSQL 17 (SQLModel, Alembic), Redis (read cache)
- Docker Compose, `uv`

## Getting started

1. Start PostgreSQL, Redis, OpenBao, and the service:

   ```bash
   docker compose up -d
   ```

2. Install dependencies and run migrations:

   ```bash
   uv sync
   uv run alembic upgrade head
   ```

3. Start the FastAPI server:

   ```bash
   uv run fastapi dev main.py
   ```

## Docs

- [SPEC.md](./docs/SPEC.md): system design, data model, and design decisions (`D1` to `D11`)
- [DESIGN.md](./docs/DESIGN.md): purpose, scope, MVP framing, and current implementation overview
- [dev-notes.md](./docs/dev-notes.md): working TODOs, open design questions, and rough notes
