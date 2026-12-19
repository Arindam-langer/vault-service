from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, RootModel


class PII_data(RootModel[dict[str, Any]]):
    pass


class TokenColumn(str, Enum):
    CIPHERTEXT = "ciphertext"
    ENCRYPTED_DEK = "encrypted_dek"
    IV = "iv"
    AUTH_TAG = "auth_tag"
    KEY_VERSION = "key_version"
    REVOKED = "revoked"


class Permission(str, Enum):
    TOKENS_CREATE = "tokens:create"
    TOKENS_READ = "tokens:read"
    TOKENS_REVOKE = "tokens:revoke"
    LOGS_READ = "logs:read"
    KEYS_READ = "keys:read"  # list api keys
    KEYS_MANAGE = "keys:manage"  # create, change perms, rotate, revoke api keys
    ENCRYPTION_ROTATE = "encryption:rotate"  # rotate / retire the tenant's openbao key


class KeyStatus(str, Enum):
    ACTIVE = "active"
    MIGRATE = "migrate"
    RETIRED = "retired"


class APIKeyStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"


class AuditOperation(str, Enum):
    TOKENS_CREATE = "tokens:create"
    TOKENS_READ = "tokens:read"
    TOKENS_REVOKE = "tokens:revoke"
    ENCRYPTION_READ = "encryption:read"
    ENCRYPTION_ROTATE = "encryption:rotate"
    ENCRYPTION_RETIRE = "encryption:retire"
    LOGS_READ = "logs:read"


class AuditResult(str, Enum):
    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"


DEFAULT_PERMISSIONS = [
    Permission.TOKENS_READ,
    Permission.TOKENS_CREATE,
    Permission.TOKENS_REVOKE,
]


class APIKeyReq(BaseModel):
    key_name: str = Field(min_length=1, max_length=100)
    permissions: list[Permission] = Field(
        default_factory=lambda: list(DEFAULT_PERMISSIONS), min_length=1
    )
    expires_at: datetime | None = None


class APIKeyRes(BaseModel):
    api_key_id: str
    tenant_id: str
    key_name: str
    key_prefix: str
    permissions: list[Permission]
    status: APIKeyStatus
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    api_key: str | None = None


class TenantReq(BaseModel):
    tenant_name: str = Field(min_length=1, max_length=100)


class TenantRes(BaseModel):
    tenant_id: str
    tenant_name: str
    kms_key_name: str
    status: str
    created_at: datetime
