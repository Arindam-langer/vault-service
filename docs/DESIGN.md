# Vault Service

## Purpose and scope

The goal of this service is to provide ability for a client to successfully store PII data safely in another place instead of in there db we store it as a token in our db along with various information like the DEK(Dynamic Encryption Key), IV, PII Data, key version etc we used to encrypt the token.
So the client can fetch the data and does not have to think about the safety of the personal Data.

The service is used by mostly by simple company clients where they send data and get a token in return and they can fetch the PII data.

### MVP (Most Viable Product)

The MVP would be if we can onboard different clients and we can have them handle different just the access to do CRUD on the pii tokens and ability to rotate the master tokens etc. and just separation of concern on how they access the APIs nothing more.

---

## State

### What works right now

- **FastAPI server (`main.py`):** Exposes `GET /healthz` (`204 No Content`) and mounts the token and key lifecycle routers.
- **Envelope encryption (`helper/crypto.py`):** Accepts arbitrary JSON (`PII_data`), serializes it, generates a random 256-bit DEK and 12-byte IV per record, encrypts with AES-256-GCM (no AAD yet), and wraps the DEK locally using `aes_key_wrap` with `MASTER_KEY` and `KEY_VERSION` from `.env`.
- **Token CRUD (`routers/token_route.py`, `services/token_service.py`):**
  - `POST /token/vault` — encrypts PII and stores `token_id`, `ciphertext`, `auth_tag`, `iv`, `encrypted_dek`, and `key_version` in PostgreSQL.
  - `GET /token/vault/{token_id}` — fetches and decrypts PII; returns `404` if missing and `409` if revoked.
  - `DELETE /token/vault/{token_id}` — sets `revoked = True` on the token row.
- **Database (`db/models.py`, `alembic/`, `docker-compose.yml`):** PostgreSQL 17 containers (`vault-db` and `kms-db`) with SQLModel tables (`Token` and `KMS`) and Alembic migrations.

### What is stubbed or not built yet

- **OpenBao integration (`helper/openbao.py`):** Has `create_key()` and `list_keys()` helpers; `encrypt_dek()`, `decrypt_dek()`, `rewrap_dek()`, and `rotate_key()` are stubs (`...`).
- **Key lifecycle routes (`routers/key_lifecycle_route.py`):** `POST /keys/{key_id}/rotate` and `POST /keys/{key_id}/revoke` return `200 OK` without logic.
- **Not yet implemented:** Multi-tenancy, API-key authentication/permissions, audit logging, AAD binding, background/lazy DEK rewrapping, crypto-shredding, Redis caching, batch endpoints, and the Go port.
