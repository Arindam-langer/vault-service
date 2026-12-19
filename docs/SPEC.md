# Vault Service — System Design

**Purpose:** encrypt PII and return an opaque token; decrypt on demand. Envelope encryption (per-record DEK wrapped by a per-tenant master key).

## Core model

- A **tenant** owns many **API keys**; each API key carries a **permission set**.
- Each tenant has its own **master key** managed by the KMS.
- Every request resolves its tenant **from the validated API key**, never from a caller-supplied `tenant_id`.

## Data stores

- **Vault DB (Postgres):** one database — tenants, API-key hashes, PII tokens, key references, audit logs (D1).
- **KMS:** per-tenant master keys + versions + status, behind a `KMSClient` interface (D2).
- **Redis:** read cache for token lookups (later phase).

## Entities

### Tenant
`tenant_id`, `name`, `kms_key_name`, `created_at`, `status` (D14)

### API key
`api_key_id`, `tenant_id`, `key_name`, `key_prefix`, `key_hash`, `permissions[]`, `status`, `created_at`, `updated_at`, `expires_at`, `revoked_at` (D7)

### Key version (KMS)
`tenant_id`, `key_version`, `encrypted_master_key`, `status` (`active` | `migrate` | `retired`), `created_at`, `updated_at`

### PII token
`token_id`, `tenant_id`, `ciphertext`, `iv` (nonce), `auth_tag`, `encrypted_dek`, `key_version`, `revoked`, `created_at`

### Audit log
`event_id`, `tenant_id`, `actor_api_key_id`, `operation`, `resource_id`, `status`, `timestamp`

## Encryption flow (envelope, AES-256-GCM)

**Create:**
1. Validate API key + `tokens:create` permission; resolve tenant.
2. Generate a random 256-bit **DEK** for this record (D3).
3. Generate a random 96-bit **IV**.
4. `AES-256-GCM(DEK, IV, plaintext, AAD)` → ciphertext + auth tag; `AAD = token_id + tenant_id` (D8).
5. Wrap DEK with the tenant's master key (`aes_key_wrap`) → `encrypted_dek`.
6. Store ciphertext, iv, auth_tag, encrypted_dek, key_version, tenant_id.
7. Return opaque `token_id`.

**Retrieve:**
1. Validate API key + `tokens:read`; resolve tenant; verify token belongs to tenant.
2. Load record, unwrap DEK with the master key for its `key_version`.
3. Decrypt + authenticate; return PII JSON.

**Delete / revoke:** soft-revoke, then scheduled crypto-shred (D6).

## Key lifecycle

**Rotate (per tenant):**
1. KMS creates a replacement master key; store its reference.
2. New key becomes `active` for writes; old key retained for existing records.
3. Background job rewraps existing `encrypted_dek` values onto the new version.

**Retire:** requires a replacement `active` key; old key stops encrypting, stays decrypt-only.

## API (target)

Tenant, API-key and encryption-key routes use the `/v1` prefix; token routes don't (not needed without outside clients, decided dec 13). All endpoints require a valid API key except the admin-token routes (D9).

**Tenants**
- `POST /v1/tenants` — create tenant + provision KMS key. Admin token only (D9).
- `DELETE /v1/tenants/{tenant_id}` — delete tenant (keys, PII, retention, key lifecycle). Admin token only (D9).

**API keys**
- `POST /v1/tenants/{tenant_id}/api-keys` — create key; default permissions = token CRUD (`tokens:create`, `tokens:read`, `tokens:delete`). Needs `keys:manage`.
- `GET /v1/tenants/{tenant_id}/api-keys` — list metadata (never raw keys or hashes). Needs `keys:read`.
- `PATCH /v1/api-keys/{api_key_id}/permissions` — update permissions. Needs `keys:manage`.
- `POST /v1/api-keys/{api_key_id}/rotate` — new raw key, old invalidated. Needs `keys:manage`.
- `DELETE /v1/api-keys/{api_key_id}` — revoke key (sets `status` + `revoked_at`, row is kept for audit). Needs `keys:manage`.

**PII tokens**
- `POST /token/vault` — create token (`tokens:create`).
- `GET /token/vault/{token_id}` — retrieve PII (`tokens:read`).
- `DELETE /token/vault/{token_id}` — revoke/delete (`tokens:delete`).

**Encryption keys**
All act on the caller's own tenant key (from the API key); no tenant or key name in the URL, so a key can never reach another tenant's master key.
- `GET /v1/encryption-keys` — latest / min decryption / min encryption version. Needs `encryption:rotate`.
- `POST /v1/encryption-keys/rotate` — new key version. Needs `encryption:rotate`.
- `POST /v1/encryption-keys/retire?min_decryption_version=N` — versions below N can't decrypt (default: everything but the latest). Needs `encryption:rotate`.

**Audit logs**
- `GET /v1/audit-logs` — read events (`logs:read`), tenant-scoped, filter + paginate.

## Auth & permissions

- **API key** (service-to-service) with permissions loaded from the key record (D11).
- Middleware: validate key → load permission set → compare against endpoint's required permission.
- Permissions (D13):
  - `tokens:create`, `tokens:read`, `tokens:delete` (token-level revoke)
  - `logs:read`
  - `keys:read` (list API keys), `keys:manage` (create, update permissions, rotate, revoke API keys)
  - `encryption:rotate` (rotate / retire the tenant's KMS key)
- Every API-key permission is scoped to the caller's own tenant. Creating and deleting tenants is **not** an API-key permission; only the bootstrap admin token can do it (D9).
- Verify flow (D15): take the prefix (first 11 chars, e.g. `vk_3302401e`) → find the row by prefix → argon2 verify the full key against that row's hash → check `status = active` and not past `expires_at` → check the route's permission is in the list. Any failure before the permission check is the same `401 invalid api key`; a missing permission is `403`. The route gets the key row back and uses its `tenant_id`; the tenant is never taken from the request body.
- No privilege escalation (add when API keys can call the key routes; while only the admin token can, it always passes): when creating a key or updating permissions, the requested permissions must be a subset of the caller's own permissions, else 403.
- Audit logging is **automatic**; clients cannot submit arbitrary log records.

## Phases

1. Auth + tenant isolation (`tenant_id` on tokens, permission middleware).
2. KMS-backed key lifecycle (rotate/retire endpoints wired to `key_version`).
3. Revocation + retention (crypto-shred) + audit-log table.
4. Redis read cache; batch token endpoints.
5. Go port + benchmark (k6/wrk) vs Python.

---

## Design decisions

Each decision states the chosen option, the alternatives considered, and the rationale.

### D1 — Data store layout
- **Chosen:** one Postgres "vault" DB.
- **Alternatives:** two DBs (PII + non-PII) as the original doc; separate Postgres instances.
- **Why:** the security boundary is encryption + authz, not physical separation. One DB is simpler to operate and keeps writes transactionally consistent; splitting adds cross-DB consistency work with little gain at this scale. Revisit only if a regulator mandates isolation.

### D2 — KMS implementation
- **Chosen:** OpenBao Transit Secrets Engine wrapped in plain functions in `helper/openbao.py` (`enable_transit`, `create_key`, `encrypt_dek`, `decrypt_dek`, `rewrap_dek`, `rotate_key`, `get_key_metadata`) using one shared `requests.Session` with a 5s timeout.
- **Alternatives:** `Protocol`/class interface up front (like Go interfaces); direct HTTP calls inside `crypto.py` / services; AWS KMS / GCP KMS.
- **Why:** keeps OpenBao URLs, `X-Vault-Token` headers, and base64/JSON handling out of `crypto.py`, while staying KISS with zero class/interface boilerplate while we only have one KMS and one tenant. If we add another KMS later, we can extract an interface then.

### D3 — DEK source
- **Chosen:** generate the DEK locally; KMS/master key only wraps/unwraps it.
- **Alternatives:** KMS `GenerateDataKey` per record.
- **Why:** avoids a KMS network round-trip on every write (latency + per-call cost) while giving the same protection. The master key — the secret that must be guarded — still lives only in the KMS.

### D4 — Searchable PII
- **Chosen:** non-deterministic encryption (random DEK+IV); add an opt-in blind index (HMAC of the normalized value) only for fields that need equality search.
- **Alternatives:** deterministic encryption (searchable, leaks equality); no search at all.
- **Why:** randomized encryption is the secure default; deterministic leaks patterns across records. A blind index gives lookup without exposing plaintext, scoped to just the fields that require it.

### D5 — Key hierarchy
- **Chosen:** three tiers — KMS root key → per-tenant master key → per-record DEK.
- **Alternatives:** two tiers (master → DEK); direct master encryption of payload.
- **Why:** root key never leaves the KMS; per-tenant master keys enable per-tenant rotation and isolation; per-record DEKs limit blast radius and let us rotate without re-encrypting the payload.

### D6 — Delete semantics
- **Chosen:** soft-revoke (deny access) + scheduled crypto-shred (destroy `encrypted_dek`) after the retention window.
- **Alternatives:** hard delete immediately; soft-revoke only.
- **Why:** immediate hard delete breaks audit/retention; soft-only fails GDPR erasure. Crypto-shred makes the data permanently unrecoverable while keeping the audit row intact.

### D7 — API-key storage
- **Chosen:** store a hash (Argon2id) of the key; show the raw key once at create/rotate.
- **Alternatives:** plaintext; reversible encryption.
- **Why:** keys are only ever verified, never read back, so a one-way hash suffices and shrinks the blast radius. Reversible encryption adds a second secret to protect and allows secret recovery we don't want.

### D8 — AAD binding
- **Chosen:** bind `token_id` + `tenant_id` as GCM Additional Authenticated Data. Not `key_version`: a rewrap changes `key_version` without re-encrypting the payload, so including it would break decryption after the first rewrap.
- **Alternatives:** no AAD.
- **Why:** authenticates the record's context, so an attacker with DB access cannot swap ciphertext between rows or tenants. Near-zero cost.

### D9 — Tenant bootstrap auth
- **Chosen:** a platform-admin credential (out-of-band bootstrap token) authorizes the first tenant creation; later tenants are created via an admin-only path.
- **Alternatives:** open self-serve signup; email-verified signup.
- **Why:** tenant creation provisions a KMS key and must be privileged. A bootstrap admin key solves the chicken-and-egg (no API key exists yet) and blocks abuse; self-serve can be layered on later.

### D10 — Service model
- **Chosen:** tokenization vault — `token_id` is an opaque handle; callers never receive keys or ciphertext, only PII via an authorized read.
- **Alternatives:** encryption-as-a-service returning ciphertext for the client to store.
- **Why:** centralizing ciphertext lets us enforce access control and revocation in one place and keeps clients simple. Client-side ciphertext storage would push key management and policy onto every caller.

### D11 — Auth mechanism
- **Chosen:** API keys for service-to-service callers, with permissions stored on the key record.
- **Alternatives:** JWT with permissions in claims.
- **Why:** callers are backend services, so long-lived, centrally revocable API keys fit better than short-lived user tokens; permission changes take effect immediately without token reissue. JWT can be added for user-facing flows later.

### D12 — Container memory locking (`IPC_LOCK`)
- **Chosen:** grant `cap_add: [IPC_LOCK]` to the OpenBao container in `docker-compose.yml`.
- **Alternatives:** default container capabilities (no `IPC_LOCK`); setting `disable_mlock: true`.
- **Why:** OpenBao holds unseal keys and Transit master keys in memory and calls `mlock()` so the Linux kernel cannot swap those pages to disk. Without `IPC_LOCK`, production OpenBao refuses to start when `disable_mlock` is off, and dev mode runs without memory pinning—meaning memory pressure could leak key material to swap.

### D13 — Permission model
- **Chosen:** one flat list of permissions on the API key, covering both token-level actions (`tokens:*`) and tenant-level management (`keys:*`, `encryption:rotate`, `logs:read`), all scoped to the key's tenant. Tenant create/delete stays with the bootstrap admin token. A key can only grant permissions it already holds.
- **Alternatives:** separate admin keys per tenant; roles that bundle permissions.
- **Why:** one list keeps the auth check the same for every endpoint (is the required permission in the key's list). Scoping to the tenant means a leaked key can never touch another tenant, and keeping tenant create/delete off API keys means one leaked key can't wipe a customer. The subset rule stops a `keys:manage` key from minting a key with full access. Edge case left for later: a tenant revoking its last `keys:manage` key; the admin token can recover it in v1.

### D14 — Per-tenant KMS key name
- **Chosen:** store `kms_key_name` on the tenant row, set to `tenant-{tenant_id}` at creation.
- **Alternatives:** derive the key name from `tenant_id` in code, no column.
- **Why:** day to day it behaves like the derived name, but the column lets us point a tenant at a brand new key (e.g. after a leak, where rotation isn't enough because old versions still decrypt) with a one-row update, lets tests use their own keys, and makes the key visible in the DB when debugging. Also leaves room for multiple vaults per tenant later.

### D15 — API-key verify: no dummy hash, no `last_used_at`
- **Chosen:** when the prefix isn't found, reject right away without running argon2. Don't track `last_used_at` on keys.
- **Alternatives:** run argon2 against a dummy hash when the prefix isn't found, so every wrong key takes the same time; update `last_used_at` on every authenticated request.
- **Why:**
  - **Dummy hash:** without it, a made-up prefix gets rejected in ~1ms while a real prefix with a wrong secret takes ~50ms (argon2), so response timing reveals which prefixes exist. That leak is small: the prefix isn't secret, and the key still needs its 32 random secret bytes, which can't be guessed. The fix has a real cost: every request with a made-up prefix would burn a full argon2 hash (slow and memory-heavy on purpose), so a flood of junk keys turns into needless CPU and memory load. Not worth it for v1.
  - **`last_used_at`:** it's one extra DB write on every request just to keep a timestamp. Audit logs already record who used which key and when, so the column adds load without adding information. Column dropped.
- **Security improvement (revisit if):** if prefix enumeration ever matters (e.g. a security review flags it, or prefixes start meaning something), add the dummy-hash check together with per-IP rate limiting on failed auth, so the extra argon2 work can't be abused.

