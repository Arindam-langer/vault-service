# Vault Service

A multi-tenant PII tokenization vault. A client sends sensitive JSON (names, emails, SSNs, etc), the vault stores it encrypted and gives back a token id. The client keeps the token id in its own database, and the real data only comes back through the vault.

I built it to learn how envelope encryption, key rotation and tenant isolation actually work, not just read about them. Python, FastAPI, PostgreSQL and [OpenBao](https://openbao.org) (the open source fork of HashiCorp Vault).

![How PII is stored and read](docs/diagrams/pii-flow.png)

**The main idea:** the database only holds encrypted data, and the keys that unlock it live in OpenBao and never leave it. A stolen database alone can't be decrypted.

## How encryption works

Every token gets its own data key (DEK). OpenBao only ever sees that key, never the PII.

**Store** (`POST /token/vault`):

1. Make a new random 256-bit DEK and a random IV for this token.
2. Encrypt the PII with AES-256-GCM using the DEK. The AAD is `tenant_id:token_id`, which ties the ciphertext to this token and tenant. Copy a row to another token or tenant and it won't decrypt.
3. Send the DEK to OpenBao, which wraps (encrypts) it with the tenant's master key.
4. Save the ciphertext, IV, auth tag, wrapped DEK and key version in Postgres. Forget the plain DEK.

**Read** (`GET /token/vault/{token_id}`) does the same backwards: load the row, OpenBao unwraps the DEK, decrypt the PII.

Each tenant has its own master key in OpenBao, so tenants never share a key.

## Key rotation

Rotating a master key only creates a new key version. Old tokens are still wrapped with the old version, so they need a **rewrap**: OpenBao re-encrypts the DEK with the new version. The PII ciphertext doesn't change, only the wrapped DEK does.

![Key rotation and crash recovery](docs/diagrams/key-rotation.png)

**How I ended up here.** This took three designs:

1. **Snapshot:** save the set of tokens that exist when a rotation starts, rewrap that set, then retire and trim the old version automatically.
2. **Job table:** a table with a status column (`running`, `done`, `failed`) so the app remembers an unfinished job after a crash.
3. **HashiCorp's way (what I built):** I read how HashiCorp says to rewrap after rotation, and their answer is to not save any state. Every token already stores its key version, so "tokens below the latest version" _is_ the list of work left. If the job crashes, run it again and it finishes the rest.

Like HashiCorp, the client decides when to rewrap. The difference: in Vault the client app also does the work, because Vault doesn't store the client's data. Here the vault stores the tokens, so the client only starts it and the vault does the work.

**What happens on rotate:**

- `POST /v1/encryption-keys/rotate` makes the new version. New tokens use it straight away, old tokens keep working on the old version.
- The client starts the rewrap with `POST /v1/encryption-keys/rewrap` (`202`). The worker runs in the background for that tenant only, 100 tokens at a time, until none are left on an old version.
- The client polls `GET /v1/encryption-keys/rewrap` to see `tokens_on_old_versions` and `done`.
- **Crash recovery:** a check in the app runs the worker for every tenant that still has old-version tokens, at startup and every hour after that. So a rewrap a crash cut short gets finished, and so does one the client never started. Rewrapping only re-encrypts the key, never the PII, so it's always safe to finish. No job table needed.
- **Lazy rewrap:** reading an old token also rewraps it, so tokens keep working during all of this.
- The worker, the loop and lazy rewrap can all touch the same token, so every save checks the version it read first (`WHERE key_version = expected`). If someone else already rewrapped it, the save does nothing. That's optimistic concurrency, no locks.

**Retire** (`POST /v1/encryption-keys/retire`) blocks old versions from decrypting. It's manual, and it returns `409` while any token is still on an old version, so you can't lock yourself out of your own data. I don't **trim** old versions (OpenBao can delete them forever) because a backup from before the rotation would become unreadable. Retire alone can be undone, trim can't.

## Revoke and delete

- `DELETE /token/vault/{token_id}` **revokes** a token. Reads get `409` straight away.
- `POST /token/vault/{token_id}/unrevoke` undoes it.
- A cleanup job **hard deletes** tokens that have been revoked for more than 30 days. It's one `DELETE ... RETURNING` query, and it writes one audit row per deleted token in the same commit.

My first plan was crypto-shred (destroy the DEK, keep the row). I dropped it for v1: revoke plus a real delete is simpler, and unrevoke gives a grace period for mistakes.

## Tenants, API keys and permissions

- An admin token (`X-Admin-Token` header) creates tenants and API keys. Creating a tenant also creates its master key in OpenBao.
- API keys are shown only once and stored as a SHA-256 hash. A fast hash is safe here because a key is 32 random bytes (256 bits), so there's nothing to guess. I first used Argon2, the slow hash meant for passwords, and a load test showed it took 68% of the CPU and about 64MB per request. The `vk_xxxxxxxx` prefix is stored to find the row quickly.
- Each key has permissions: `tokens:create`, `tokens:read`, `tokens:revoke`, `encryption:rotate`, `logs:read`.
- **The tenant always comes from the API key, never from the request.** Another tenant's token returns `404`, not `403`, so you can't even tell it exists. That stops one tenant reading another's data by guessing ids.
- Auth is a FastAPI dependency on each route, not middleware: `401` for a bad key, `403` for a missing permission.

## Open problem: who is the admin?

Right now the "admin" is just whoever knows `VAULT_ADMIN_TOKEN` from `.env`, which is me, the person running the service. It's really a bootstrap token, like HashiCorp Vault's root token: fine for getting the first tenant in, but it shouldn't be how a real service runs:

- **Customers can't sign up.** I have to create their tenant and their API keys for them with curl.
- **The vault creates the admin, and it shouldn't.** A vault's job is storing and protecting data. Creating accounts and logging people in is a different job.
- **The admin token is full access.** It can create an API key for any tenant, so whoever holds it can read any tenant's PII.
- **Admin actions aren't audited.** Creating tenants and API keys leaves no audit row, so nobody can see if the admin made a key and read someone's data.
- **One shared secret.** No way to tell who did what, or take access away from one person.

**How it should work** (designed, not built):

1. A person **signs up** through a separate auth service (email and password, or Google). The vault doesn't handle passwords or logins.
2. Signup creates their tenant and its OpenBao key, and that person becomes the tenant's **owner**.
3. The owner logs in and runs their own account. The operator never touches it.
4. **Roles (RBAC)** inside each tenant, kept simple:
   - **Owner:** exactly one. Can do everything, and is the only one who can invite or remove members, transfer ownership, or delete the tenant.
   - **Members:** invited by the owner, and get exactly the permissions the owner gives them (managing API keys, rotating keys, reading audit logs). No fixed "admin" tier in between: to make someone an admin, give them every permission.
   - **API keys:** for the customer's apps only, with scoped permissions like today. They never manage people.
   - **Being a member doesn't mean seeing PII.** People manage the account, apps read the data, so every PII read is tied to an API key. (Skyflow does something similar: even a vault owner sees redacted data by default.)
5. Every owner and member action gets an audit row, with `performed_by = user`.
6. The operator token only stays for operator jobs (like suspending a tenant), audited, and ideally can't create keys inside a customer's tenant at all.

The `keys:read` and `keys:manage` permissions already exist in the code for this, but nothing uses them yet.

## Audit log

Not every request gets logged, only the ones that matter:

- **Logged:** token create, read (someone saw PII), revoke, unrevoke and delete; key rotate and retire; reading the audit log; every `403`.
- **Not logged:** key metadata reads, starting a rewrap, polling progress. They show no secrets and change nothing, and logging them would bury the important rows.

This roughly follows what PCI DSS asks an audit trail to record. Rows never store PII, and the code can only add and list them, never edit or delete. A row is written during the request, so if the log write fails, the request fails too. Tenants read their own logs with `GET /v1/audit-logs` (filter by `token_id`, paged).

## API

Token and key routes need `Authorization: Bearer <api key>`. Tenant and API key routes need `X-Admin-Token`.

| Method   | Route                                    | Permission          | What it does                                    |
| -------- | ---------------------------------------- | ------------------- | ----------------------------------------------- |
| `GET`    | `/healthz`                               | none                | Health check                                    |
| `POST`   | `/token/vault`                           | `tokens:create`     | Store PII, get a token id                       |
| `GET`    | `/token/vault/{token_id}`                | `tokens:read`       | Get the PII back (lazy rewrap)                  |
| `DELETE` | `/token/vault/{token_id}`                | `tokens:revoke`     | Revoke a token                                  |
| `POST`   | `/token/vault/{token_id}/unrevoke`       | `tokens:revoke`     | Undo a revoke                                   |
| `GET`    | `/v1/encryption-keys`                    | `encryption:rotate` | Key versions                                    |
| `POST`   | `/v1/encryption-keys/rotate`             | `encryption:rotate` | New key version (doesn't rewrap)                |
| `POST`   | `/v1/encryption-keys/rewrap`             | `encryption:rotate` | Start rewrapping old tokens (`202`)             |
| `GET`    | `/v1/encryption-keys/rewrap`             | `encryption:rotate` | Rewrap progress                                 |
| `POST`   | `/v1/encryption-keys/retire`             | `encryption:rotate` | Block old versions (`409` until rewrap is done) |
| `GET`    | `/v1/audit-logs`                         | `logs:read`         | This tenant's audit log                         |
| `POST`   | `/v1/tenants`                            | admin               | Create a tenant and its OpenBao key             |
| `GET`    | `/v1/tenants`, `/v1/tenants/{tenant_id}` | admin               | List or get tenants                             |
| `POST`   | `/v1/tenants/{tenant_id}/api-keys`       | admin               | Create an API key (shown once)                  |
| `GET`    | `/v1/tenants/{tenant_id}/api-keys`       | admin               | List a tenant's API keys                        |
| `PATCH`  | `/v1/api-keys/{api_key_id}/permissions`  | admin               | Change a key's permissions                      |
| `POST`   | `/v1/api-keys/{api_key_id}/rotate`       | admin               | Replace a key                                   |
| `DELETE` | `/v1/api-keys/{api_key_id}`              | admin               | Revoke a key                                    |

The full request and response shapes are in the FastAPI docs at `/docs` once the server is running.

## Quick start

You need Docker and [uv](https://docs.astral.sh/uv/).

```bash
cp .env.example .env
docker compose up -d --wait          # postgres + openbao (dev mode)
uv sync
uv run python -m scripts.setup_openbao   # turns on openbao's transit engine
uv run alembic upgrade head
uv run fastapi dev main.py           # http://127.0.0.1:8000/docs
```

Or run the app in Docker too (no uv needed):

```bash
cp .env.example .env
docker compose --profile app up -d --build --wait     # postgres + openbao + the app
docker compose --profile app run --rm app python -m scripts.setup_openbao
docker compose --profile app run --rm app alembic upgrade head
```

The app image runs as a non-root user, and `.env` never goes into it: settings come in as environment variables. Plain `docker compose up` (no profile) still starts only Postgres and OpenBao, which is what local dev and CI use.

Then, in another terminal (needs `jq`):

```bash
ADMIN="X-Admin-Token: change-me-admin-token"

# make a tenant and an api key for it
TENANT=$(curl -s -X POST localhost:8000/v1/tenants -H "$ADMIN" \
  -H "Content-Type: application/json" -d '{"tenant_name": "acme"}' | jq -r .tenant_id)
KEY=$(curl -s -X POST localhost:8000/v1/tenants/$TENANT/api-keys -H "$ADMIN" \
  -H "Content-Type: application/json" -d '{"key_name": "acme backend"}' | jq -r .api_key)

# store some PII, get a token id back
TOKEN=$(curl -s -X POST localhost:8000/token/vault -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"name": "Jane Doe", "ssn": "123-45-6789"}' | jq -r .tokenId)
echo $TOKEN

# get the PII back
curl -s localhost:8000/token/vault/$TOKEN -H "Authorization: Bearer $KEY" | jq
```

## Tests and CI

```bash
uv run pytest
```

The tests run against the real Postgres and OpenBao from Docker Compose, in a separate `vault_test` database. They cover encryption, tenant isolation, rotation and rewrap (including a crash), retire, revoke, cleanup and the audit log. GitHub Actions runs `ruff` and `pytest` on every push.

## Deployment (CD): still to do

CI runs on every push, and the app is containerized, but nothing deploys it yet. This is what I still need to add:

1. ~~**A Dockerfile for the app.**~~ Done: `Dockerfile` plus the `app` service in `docker-compose.yml`.
2. **Build and push the image in CI.** After tests pass, GitHub Actions builds the image and pushes it to GitHub Container Registry (GHCR), tagged with the commit SHA.
3. **A server to run it on.** Either a small VPS running `docker compose`, or a platform like Fly.io or Render that runs the image.
4. **Secrets in GitHub.** The DB password, OpenBao token, admin token and SSH key go into GitHub Actions secrets, not `.env`.
5. **A deploy job.** It SSHes to the server and runs `docker compose pull`, `alembic upgrade head` and `docker compose up -d`. It only runs on pushes to `main`, after CI passes.
6. **A health check after deploy.** Hit `/healthz`, and if it fails, fail the job (and maybe roll back to the previous image tag).

**The blocker is OpenBao.** It runs in dev mode, so its keys live in memory. Every deploy or server restart would wipe the master keys, and every token in Postgres would become permanently unreadable. Before CD can work, OpenBao has to run in real server mode:

- **Storage on disk**, so keys survive restarts.
- **Unsealing after each restart**, which means entering unseal keys to unlock it. Dev mode skips this.
- **A limited token for the app** instead of root, which also fixes the first known limit below.

## Known limits

Things I know are not production ready:

- **The app uses OpenBao's root token.** A real setup would use a token that can only use this app's transit keys.
- **OpenBao runs in dev mode.** Keys live in memory and are gone after a restart. Fine for local use only.
- **The audit row and the change it records are separate commits.** A crash between them could lose one audit row.
- **Background jobs run inside the app.** With several app instances, every instance runs them. That's safe, because of the version check and `DELETE ... RETURNING`, just wasteful. A real queue would fix it.
- **Backups still hold revoked tokens** after the cleanup job deletes them from the live database.
- **The admin token is full access and isn't audited.** See [Open problem: who is the admin?](#open-problem-who-is-the-admin).
- **Anyone with direct database access could edit audit rows.** The code can't, but the database doesn't stop it.

## Not in v1

Left out on purpose: customer sign up with owner and admin roles (see above), a Redis read cache, batch endpoints, trimming old key versions, crypto-shred, a job queue.
