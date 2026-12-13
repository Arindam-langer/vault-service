# Decrypt flow: `GET /token/vault/{token_id}`

What happens, file by file and function by function, when a client reads a token.
Line numbers are from commit `f11dd34` (helper/crypto.py lines shifted by ~1 after the AAD change). If the code moves, update them.

---

## 1. Call tree

```
GET /token/vault/{token_id}
│
├─ routers/token_route.py : get_token()                         L26-31
│    └─ Depends(get_session) → db/database.py : get_session()     L15-17   opens a DB session
│
└─ services/token_service.py : get_token_service()              L52-100
     │
     ├─ (a) load the row
     │    └─ db/crud.py : get_token()                             L16-21   SELECT ... WHERE token_id = ?
     │         ├─ None         → 404 "Token not found"            L55-60
     │         └─ revoked=True → 409 "Token is already revoked"   L61-66
     │
     ├─ (b) decrypt                                               L68-76
     │    └─ helper/crypto.py : decrypt_data(token)               L40-49
     │         ├─ base64-decode ciphertext, auth_tag, iv          L41-43
     │         ├─ helper/openbao.py : decrypt_dek(encrypted_dek)  L62-69
     │         │    └─ POST {BAO_ADDR}/v1/transit/decrypt/{key}
     │         │         OpenBao reads "vault:vN:..." and picks version N itself
     │         │         returns the plaintext DEK (base64) → bytes
     │         ├─ AESGCM(dek).decrypt(iv, ciphertext + auth_tag, AAD=token_id)  checks the tag + that the row belongs to this token_id
     │         └─ json.loads → PII_data.model_validate            L48-49
     │
     ├─ (c) lazy rewrap, only if the row is on an old key version  L78-95
     │    ├─ helper/openbao.py : get_key_metadata()               L89-92
     │    │    └─ GET /v1/transit/keys/{key} → latest_version
     │    ├─ if int(row.key_version) < latest_version:            L80
     │    │    ├─ helper/openbao.py : rewrap_dek(encrypted_dek)   L72-80
     │    │    │    └─ POST /v1/transit/rewrap/{key}
     │    │    │         unwrap with old version + wrap with latest, all inside OpenBao
     │    │    │         → parse_key_version("vault:vM:...") = "M"   L24-28
     │    │    └─ db/crud.py : update_wrapped_dek(...)            L43-57
     │    │         UPDATE token SET encrypted_dek=?, key_version=?
     │    │         WHERE token_id=? AND key_version=<old version>  ← optimistic concurrency
     │    │         rowcount == 1 → updated, rowcount == 0 → someone else already did it
     │    └─ any exception here → log a warning, keep going        L94-95
     │
     └─ (d) return {"token_id": ..., "pii_data": ...}             L97-100
```

---

## 2. Sequence diagram

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as token_route.get_token
    participant S as token_service.get_token_service
    participant DB as Postgres (crud.py)
    participant CR as crypto.decrypt_data
    participant B as OpenBao Transit

    C->>R: GET /token/vault/{token_id}
    R->>S: get_token_service(session, token_id)
    S->>DB: get_token(token_id)
    DB-->>S: Token row (or None)
    alt row is None
        S-->>C: 404 Token not found
    else row.revoked
        S-->>C: 409 Token is already revoked
    end

    S->>CR: decrypt_data(row)
    CR->>B: transit/decrypt (encrypted_dek = "vault:vN:...")
    B-->>CR: plaintext DEK
    CR->>CR: AES-GCM decrypt(iv, ciphertext + tag)
    CR-->>S: PII_data

    S->>B: transit/keys/{key} (get latest_version)
    B-->>S: latest_version = L
    opt row.key_version < L  (lazy rewrap)
        S->>B: transit/rewrap (encrypted_dek)
        B-->>S: "vault:vL:..."
        S->>DB: UPDATE ... WHERE key_version = N
        DB-->>S: rowcount 1 (updated) or 0 (already rewrapped)
    end

    S-->>C: 200 {token_id, pii_data}
```

---

## 3. What each piece of data is

| Column | What it is | Changes on rewrap? |
|---|---|---|
| `ciphertext` | the PII, encrypted with the DEK (AES-256-GCM) | no |
| `iv` | 12-byte nonce used for that AES-GCM encryption | no |
| `auth_tag` | 16-byte GCM tag, proves the ciphertext wasn't changed | no |
| `encrypted_dek` | the DEK, wrapped by the OpenBao master key, `vault:vN:...` | **yes** |
| `key_version` | `N` from `encrypted_dek`, copied out so SQL can filter on it | **yes** |
| `revoked` | soft-delete flag | no |

Rewrap only re-locks the DEK. The PII itself is never decrypted or re-encrypted by a rotation.

---

## 4. Where it can fail

| Step | What goes wrong | Result |
|---|---|---|
| (a) | token doesn't exist | 404 |
| (a) | token was revoked | 409 |
| (b) | OpenBao down or slow (5s timeout) | 500 "Failed to decrypt token payload" |
| (b) | row's key version is below `min_decryption_version` (set by `POST /keys/{id}/revoke`) | OpenBao returns 400 → 500. Rewrap never runs for this row |
| (b) | ciphertext / iv / tag was tampered with | `InvalidTag` from AES-GCM → 500 |
| (b) | another row's crypto columns were copied into this row | AAD (token_id) doesn't match → `InvalidTag` → 500 |
| (c) | `get_key_metadata` or `rewrap_dek` fails | warning logged, read still returns 200, row stays on the old version |
| (c) | two requests rewrap the same row at once | one UPDATE wins, the other matches 0 rows. No error, nothing overwritten |

---

## 5. Version rules (latest vs minimum)

- **latest_version**: the version new wraps use. Lazy rewrap moves rows **up to this**.
- **min_decryption_version**: the floor. OpenBao refuses to unwrap anything below it.
- Lazy rewrap only touches rows that get **read**. Rows nobody reads stay on old versions forever.
  So raise `min_decryption_version` only after the background rewrap worker (v1 part d) has moved every row.
  Otherwise those rows fail at step (b) with a 500.

---

## 6. Known issues in this flow (v1 part c / d)

- **Blocking calls in `async def` routes.** `requests` (OpenBao) and the sync DB session block the event loop,
  so one slow OpenBao call stalls every other request on that worker. Likely cause of the timeouts in the rotation benchmark.
- **Extra OpenBao call on every read.** `get_key_metadata()` runs on every read, even when nothing needs rewrapping.
