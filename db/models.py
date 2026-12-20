from datetime import datetime

from sqlalchemy import Column, DateTime
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel

from helper.helper import utcnow


class Tenant(SQLModel, table=True):
    __tablename__ = "tenant"
    tenant_id: str = Field(primary_key=True)
    tenant_name: str
    kms_key_name: str = Field(unique=True)
    status: str = Field(default="active")
    created_at: datetime = Field(
        default_factory=utcnow, sa_type=DateTime(timezone=True)
    )


class Token(SQLModel, table=True):
    __tablename__ = "token"
    token_id: str = Field(primary_key=True, index=True)
    tenant_id: str = Field(foreign_key="tenant.tenant_id", index=True)
    ciphertext: str
    encrypted_dek: str
    iv: str
    auth_tag: str
    key_version: str
    revoked: bool = Field(default=False)
    revoked_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    created_at: datetime = Field(
        default_factory=utcnow, sa_type=DateTime(timezone=True)
    )


class APIKey(SQLModel, table=True):
    __tablename__ = "api_key"
    api_key_id: str = Field(primary_key=True)
    tenant_id: str = Field(foreign_key="tenant.tenant_id", index=True)
    key_name: str
    key_prefix: str = Field(unique=True, index=True)
    key_hash: str
    permissions: list[str] = Field(
        default_factory=list, sa_column=Column(JSONB, nullable=False)
    )
    status: str = Field(default="active")
    created_at: datetime = Field(
        default_factory=utcnow, sa_type=DateTime(timezone=True)
    )
    updated_at: datetime = Field(
        default_factory=utcnow, sa_type=DateTime(timezone=True)
    )
    expires_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))
    revoked_at: datetime | None = Field(default=None, sa_type=DateTime(timezone=True))


class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_log"
    event_id: str = Field(primary_key=True)
    tenant_id: str = Field(foreign_key="tenant.tenant_id", index=True)
    performed_by: str
    api_key_id: str | None = None
    operation: str
    token_id: str | None = None
    result: str
    created_at: datetime = Field(
        default_factory=utcnow, sa_type=DateTime(timezone=True)
    )
