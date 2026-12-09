# Dev Notes & Working TODOs

Rough engineering notes, open design questions, and iteration checklists moved out of `README.md`.

---

## Vault Service — Updated TODO (Current Iteration: OpenBao + Key Rotation)

**Scope for this iteration:** Single tenant, OpenBao Transit integration, master-key rotation, background rewrapping, and lazy rewrapping. Multi-tenancy and API-key authentication are outside the current scope.

### 1. OpenBao integration

- [x] Enable OpenBao Transit Secrets Engine. (`helper/openbao.py`: `enable_transit()`, verified via `scripts/setup_openbao.py`)
- [x] Create the single tenant's master encryption key in OpenBao. (`helper/openbao.py`: `create_key()`, `vault-master-key`)
- [x] Implement OpenBao client functions (kept as plain functions per KISS instead of a `Protocol`/class):
  - `encrypt_dek()`
  - `decrypt_dek()`
  - `rewrap_dek()`
  - `rotate_key()`
  - `get_key_metadata()`
- [x] Replace local `aes_key_wrap()` with OpenBao Transit encryption. (`helper/crypto.py`)
- [x] Store OpenBao's encrypted DEK ciphertext in PostgreSQL. (`vault:v<N>:...`)
- [x] Store the key version separately in `key_version` for database querying.
- [x] Use the version embedded in OpenBao ciphertext as the authoritative version. (`parse_key_version()`)
- [x] Ensure OpenBao automatically selects the appropriate key version during decryption.

> **Note:** Replaced local `aes_key_wrap()` / `MASTER_KEY` / `KEY_VERSION` in `helper/crypto.py` with `helper/openbao.py` so `Token.key_version` comes straight from OpenBao's `vault:v<N>:...` ciphertext instead of `.env`. Verified end-to-end with `scripts/test_openbao.py`, `scripts/test_crypto.py`, and `scripts/test_db.py`.

### 2. Key rotation

- [x] Implement master key rotation through OpenBao. (`POST /keys/{key_id}/rotate`)
- [x] Ensure new DEKs are wrapped using the latest key version.
- [x] Ensure existing DEKs remain decryptable using their original key versions.
- [ ] Implement a background worker to rewrap existing DEKs using OpenBao Transit.
- [x] Implement lazy rewrapping during data retrieval:
  - Identify the record's wrapping key version.
  - Decrypt the DEK through OpenBao for PII retrieval.
  - Rewrap the DEK through OpenBao using the latest version.
  - Update `encrypted_dek` and `key_version`.
  - Return the decrypted PII.
- [x] Keep PII ciphertext, IV and authentication tag unchanged during routine rotation.

### 3. Concurrency

- [x] Implement optimistic concurrency checks when updating DEKs.
- [x] Check the previously retrieved `key_version` before updating.
- [x] Update `encrypted_dek` and `key_version` together.
- [x] Prevent stale background-worker or read-request updates from overwriting newer values.

### 4. Migration completion and old-key retirement

- [ ] Define a snapshot boundary for records existing when rotation begins.
- [x] Ensure new records created after rotation use the latest key version.
- [ ] Migrate records belonging to the initial snapshot.
- [ ] Track completion against the snapshot.
- [ ] Retire the previous key version after migration completes and backup-retention requirements are satisfied.
- [ ] Configure OpenBao's minimum decryption version and key trimming when safe. (`min_decryption_version` via `POST /keys/{key_id}/revoke` done; key trimming left)

### 5. Initial migration

- [ ] Identify existing records encrypted using the current local AES Key Wrap implementation.
- [ ] Unwrap their DEKs using the existing master key.
- [ ] Wrap those DEKs using OpenBao Transit.
- [ ] Update their `encrypted_dek` and `key_version`.
- [ ] Preserve existing PII ciphertext, IV and authentication tags.

### 6. Explicitly postponed

- Migration job progress tracking and recovery.
- Read failure handling when decryption succeeds but rewrapping fails.
- API-key authenticated rotation endpoint.
- Multi-tenant authentication and tenant isolation.

---

## Open Design Questions

| Question                                                                            | Status                 |
| ----------------------------------------------------------------------------------- | ---------------------- |
| How exactly do we define the migration snapshot?                                    | Open                   |
| Is a record count sufficient, or do we need a stable record-ID boundary?            | Open                   |
| How do we track migration progress and resume interrupted jobs?                     | Postponed              |
| What happens when lazy rewrapping fails during a successful read?                   | Postponed              |
| How do we handle concurrent updates to the same record safely?                      | Version check proposed |
| When can an older key version be safely retired considering backups?                | Needs final criteria   |
| How should we handle failures during the initial AES Key Wrap to OpenBao migration? | Open                   |

---

## Earlier Rough Notes & Future Backlog

- Docker Compose (FastAPI, Postgres, Redis)
- Cleanup / crypto-shred job for revoked tokens
- Batch tokenize/detokenize (`POST /vault/batch`)
- Redis read caching
- Go port and benchmark against the Python version

### Master key rotation: open questions (early notes)

- How does it work? It is supposed to be a huge migration.
- Idea 1: only change the key version that encrypts the DEK. Treat it as a migration: a new migration table gets a copy of the data, then clear the old table.
- Idea 2: eventual consistency. Pick the master key by the token's stored version and keep using it until the token is revoked. New writes use the new key version.
- Either way: get the master key according to the version, and write new tokens with the new version.
- Question: Okta and Skyflow have multiple customers, each with their own master key. One DB for all, or multi-tenant? Unknown.

### Schema and data migrations

- Moving from SQLite to Postgres with Alembic (industry standard). Schema changes need to be written by hand, and data migrations too.
- TODO: run data migrations whenever the schema changes after this is completed.

### Roadmap reasoning (original, longer versions)

The checklist came from an AI suggestion after the basics were done.

- **Dynamic PII schemas** (done): Hardcoding fields (`name`, `email`, `phone_no`, `ssn`) limits the vault. A production vault accepts any JSON payload (`Dict[str, Any]`). Fix: the Pydantic model only validates that it is JSON.
- **PostgreSQL containerization and migration** (done): SQLite is single-file and lock-bound, unsuitable for high-throughput distributed microservices. Update `DATABASE_URL` and add connection pooling.
- **Docker Compose** (do before Redis): one `docker-compose.yml` spinning up FastAPI, Postgres and Redis with healthchecks and automatic migrations.
- **Redis read caching** (later): reads (`GET /vault/{token_id}`) dominate writes. Caching entries in Redis reduces DB IOPS.
- **Master key rotation (`POST /admin/rotate-key`)**: AES-256-GCM envelope encryption lets you rotate the master key by only re-wrapping the `encrypted_dek` column with `aes_key_wrap(new_master_key, unwrapped_dek)`, without touching the payload ciphertext.
- **Key version tracking**: multi-version key support lets legacy tokens decrypt with older master keys while DEKs are re-wrapped in a background migration.
- **Batch tokenization and detokenization (`POST /vault/batch`)**: avoids N+1 HTTP calls when microservices handle bulk data.
- **Go port and performance comparison**: per `vault design.md`, rewrite core endpoints in Go (`crypto/cipher` AES-GCM, `pgx`) and benchmark Python FastAPI against Go with `k6` or `wrk` under high concurrency.

### Code TODOs (from review)

- Bind `token_id` as AAD in `encrypt_data` and `decrypt_data`.
- Look up the master key by `token.key_version` in `decrypt_data`. It currently always uses the current `master_key`.
- Use `model_dump(mode="json")` or `model_dump_json()` so non-JSON-native types do not break serialization.
- Catch `InvalidTag` and `InvalidUnwrap` and return a generic failure.
- `encrypt_data` returns `token_id` twice (inside `Token` and as a separate value). Drop the redundant one.
